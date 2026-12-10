#!/bin/bash
set -uo pipefail

# tests/audit_log_prefix_binding_test.sh -- the legacy-prefix binding of
# the main audit log (v2 checkpoint), its migration tool, alert handling
# and dashboard visibility. See ARCHITECTURE.md "Audit log legacy prefix
# binding", security/audit_log_chain.py, security/audit_log_prefix_migrate.sh.
#
#   A  checkpoint formats and backward compatibility (v1 / v2 / invalid)
#   B  prefix definition and tampering under v2 (edit / delete / insert /
#      reorder / prepend / blank line / truncation / deletion)
#   C  atomic checkpoint writes and concurrent writers
#   D  migration --check / --apply (eligibility, refusals, backup, fault restore)
#   E  --downgrade
#   R  --restore-checkpoint (recovery from a backup)
#   F  alert handling (_handle_audit_log_integrity_alert)
#   G  dashboard visibility (collect_status.sh JSON + index.html render)
#   L  v1 prefix baseline: prefix_changed, alerting, limits, --rebaseline
#
# Fixture-only: every path is redirected into a mktemp directory via the
# WAIO_* overrides. Never touches logs/security-audit.jsonl, security/state/
# or backups/ of this checkout (G writes logs/waio-status-latest.json, as
# every collect_status test does).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

PASS=0
FAIL=0
declare -a FAILURES=()

assert_eq() {
  local label="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    PASS=$((PASS + 1)); echo "  PASS: $label"
  else
    FAIL=$((FAIL + 1)); FAILURES+=("$label (expected='$expected' actual='$actual')")
    echo "  FAIL: $label (expected='$expected' actual='$actual')"
  fi
}

assert_contains() {
  local label="$1" haystack="$2" needle="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    PASS=$((PASS + 1)); echo "  PASS: $label"
  else
    FAIL=$((FAIL + 1)); FAILURES+=("$label (expected to contain '$needle')")
    echo "  FAIL: $label (expected to contain '$needle', got: $haystack)"
  fi
}

FIXTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/waio-audit-prefix-binding-test.XXXXXX")"
trap 'chmod -R u+w "$FIXTURE_DIR" 2>/dev/null; rm -rf "$FIXTURE_DIR"' EXIT

EMPTY_SHA="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
CHAIN="security/audit_log_chain.py"
MIGRATE="./security/audit_log_prefix_migrate.sh"

fixture_reset() {
  local d="$FIXTURE_DIR/${1//[^A-Za-z0-9_-]/_}"
  chmod -R u+w "$d" 2>/dev/null; rm -rf "$d"; mkdir -p "$d/state"
  export WAIO_AUDIT_LOG="$d/audit.jsonl"
  export WAIO_AUDIT_LOG_CHECKPOINT="$d/state/checkpoint"
  export WAIO_AUDIT_INTEGRITY_ALERTS="$d/alerts.jsonl"
  export WAIO_AUDIT_LOG_LOCK_DIR="$d/lock"
  export WAIO_SHUTDOWN_LOCK="$d/SHUTDOWN.lock"
  export WAIO_GUARDIAN_STATE_FILE="$d/GUARDIAN_STATE"
  export WAIO_GUARDIAN_QUARANTINE_FILE="$d/GUARDIAN_QUARANTINE"
  export WAIO_GUARDIAN_CRITICAL_EVENTS_FILE="$d/GUARDIAN_CRITICAL_EVENTS"
  export WAIO_AUDIT_MIGRATION_BACKUP_ROOT="$d/backups"
  unset WAIO_AUDIT_MIGRATE_FAULT
}

write_legacy() {
  python3 -c "
import json, sys
with open(sys.argv[1], 'a') as f:
    for i in range(int(sys.argv[2])):
        f.write(json.dumps({'timestamp': '2026-01-01T00:00:0%dZ' % (i % 10), 'event_type': 'legacy_event',
                            'run_id': 'legacy-%d' % i, 'reason': 'pre-chain entry %d' % i}) + '\n')
" "$WAIO_AUDIT_LOG" "$1"
}

write_n() {
  local j
  for ((j = 1; j <= $1; j++)); do
    bash -c 'source security/lib.sh; audit_log test_event "run-$1" 1 TESTWORKER testdest allowed "entry $1"' _ "$j"
  done
}

# write_pre_v2_chain N -- N chained lines exactly as audit_log() wrote them
# BEFORE this change (no checkpoint_format marker on the genesis line), plus
# a v1 checkpoint: an existing deployment that has never been bound.
write_pre_v2_chain() {
  python3 -c "
import hashlib, json, sys
log, cp, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
prev = 'genesis'
with open(log, 'a') as f:
    for i in range(n):
        line = json.dumps({'timestamp': '2026-09-01T00:00:00Z', 'event_type': 'test_event', 'run_id': 'old-%d' % i,
                           'stage': '1', 'worker': 'W', 'destination': 'd', 'decision': 'allowed',
                           'reason': 'pre-v2 entry %d' % i, 'prev_hash': prev})
        f.write(line + '\n')
        prev = hashlib.sha256(line.encode()).hexdigest()
open(cp, 'w').write('%d:%s' % (n, prev))
" "$WAIO_AUDIT_LOG" "$WAIO_AUDIT_LOG_CHECKPOINT" "$1"
}

verify() { bash -c 'source security/lib.sh; verify_audit_log_integrity'; }
fmt() { python3 "$CHAIN" format "$WAIO_AUDIT_LOG_CHECKPOINT"; }
cpc() { cat "$WAIO_AUDIT_LOG_CHECKPOINT" 2>/dev/null; }
field() { cpc | cut -d: -f"$1"; }
sum_of() { if [ -f "$1" ]; then _sha "$1"; else echo absent; fi; }
_sha() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

# edit_lines PY_EXPR -- rewrites the fixture log; `lines` is the list of
# lines (no trailing newlines) and must be reassigned by the expression.
edit_lines() {
  python3 -c "
lines = open('$WAIO_AUDIT_LOG').read().split('\n')[:-1]
$1
open('$WAIO_AUDIT_LOG', 'w').write(''.join(l + '\n' for l in lines))
"
}

# bound_fixture NAME LEGACY CHAINED -- legacy prefix + chain, then a
# reviewed --apply (expectations taken from --check's own prefix values).
bound_fixture() {
  fixture_reset "$1"
  write_legacy "$2"
  write_n "$3"
  local info p_lines p_sha
  info="$(python3 "$CHAIN" prefix "$WAIO_AUDIT_LOG")"
  read -r p_lines p_sha _ <<< "$info"
  "$MIGRATE" --apply --confirm "test $1" --expect-prefix-lines "$p_lines" --expect-prefix-sha256 "$p_sha" >/dev/null 2>&1
}

apply_reviewed() {
  local p_lines p_sha
  read -r p_lines p_sha _ <<< "$(python3 "$CHAIN" prefix "$WAIO_AUDIT_LOG")"
  "$MIGRATE" --apply --confirm "$1" --expect-prefix-lines "$p_lines" --expect-prefix-sha256 "$p_sha"
}

echo "=== A: checkpoint formats and backward compatibility ==="

echo "[A1] a brand-new chain (no checkpoint, empty log) starts as v2 with an EMPTY prefix (0 lines, SHA-256 of zero bytes)"
fixture_reset a1
write_n 3
assert_eq "A1 format" "v2" "$(fmt)"
assert_eq "A1 prefix_lines" "0" "$(field 3)"
assert_eq "A1 prefix_sha256 is the empty-input hash" "$EMPTY_SHA" "$(field 4)"
assert_eq "A1 verify" "ok" "$(verify)"

echo "[A2] legacy lines already present at the first write -> v1 (unbound), never silently bound"
fixture_reset a2
write_legacy 2
write_n 3
assert_eq "A2 format" "v1" "$(fmt)"
assert_eq "A2 verify is degraded, not ok" "ok:prefix_unbound" "$(verify)"

echo "[A3] v1 with an EMPTY prefix (pre-existing deployment, chain from line 1) verifies as plain ok, stays v1 across writes"
fixture_reset a3
write_pre_v2_chain 2
assert_eq "A3 format v1" "v1" "$(fmt)"
assert_eq "A3 verify" "ok" "$(verify)"
write_n 2
assert_eq "A3 writer kept v1 (no automatic migration)" "v1" "$(fmt)"
assert_eq "A3 count advanced" "4" "$(field 1)"
assert_eq "A3 verify after writes" "ok" "$(verify)"

echo "[A4] empty prefix (v2 0:e3b0...) vs uninitialised (v1) are distinguishable: the same prepend is caught only under v2"
fixture_reset a4v1
write_pre_v2_chain 2
edit_lines "lines = ['{\"event_type\": \"forged\"}'] + lines"
assert_eq "A4 v1 + prepended line: visible as degraded" "ok:prefix_unbound" "$(verify)"
fixture_reset a4v2
write_n 2
edit_lines "lines = ['{\"event_type\": \"forged\"}'] + lines"
assert_eq "A4 v2 (empty prefix bound) + prepended line: detected" "prefix_mismatch" "$(verify)"

echo "[A5] a v2 checkpoint's prefix fields are carried forward unchanged by every write"
bound_fixture a5 3 2
P3="$(field 3)"; P4="$(field 4)"
write_n 3
assert_eq "A5 still v2" "v2" "$(fmt)"
assert_eq "A5 prefix_lines unchanged" "$P3" "$(field 3)"
assert_eq "A5 prefix_sha256 unchanged" "$P4" "$(field 4)"
assert_eq "A5 verify" "ok" "$(verify)"

echo "[A6] malformed checkpoints are checkpoint_invalid -- never read as 'no checkpoint'"
H="$(printf x | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
UPPER="$(printf '%s' "$H" | tr 'a-f' 'A-F')"
for bad in "" "abc" "5" "5:zz" "5:$H:1" "5:$H:1:$H:9" "5:$H:x:$H" "5:$UPPER" "-1:$H" "05:$H" "5:$H:1:short"; do
  fixture_reset a6
  write_n 1
  printf '%s' "$bad" > "$WAIO_AUDIT_LOG_CHECKPOINT"
  assert_eq "A6 '$bad' -> checkpoint_invalid" "checkpoint_invalid" "$(verify)"
done

echo "[A7] rollback compatibility: code that predates v2 reads a v2 checkpoint as a hash MISMATCH (loud), not as 'no checkpoint'"
bound_fixture a7 2 2
OLD_COUNT="$(cpc)"; OLD_COUNT="${OLD_COUNT%%:*}"
OLD_HASH="$(cpc)"; OLD_HASH="${OLD_HASH#*:}"
case "$OLD_COUNT" in ''|*[!0-9]*) OLD_VIEW="no_checkpoint" ;; *) OLD_VIEW="numeric" ;; esac
assert_eq "A7 old parser still sees a numeric count (so it does not fall back to ok:no_checkpoint)" "numeric" "$OLD_VIEW"
assert_eq "A7 old parser's 'hash' is not the real last-line hash (so it reports checkpoint_mismatch)" "different" \
  "$([ "$OLD_HASH" != "$(field 2)" ] && echo different || echo same)"

echo
echo "=== B: prefix definition and tampering under v2 ==="

echo "[B1] the bound values are exactly: lines before the genesis line, SHA-256 of those exact bytes"
bound_fixture b1 3 2
EXPECT_SHA="$(python3 -c "
import hashlib
data = open('$WAIO_AUDIT_LOG', 'rb').read()
print(hashlib.sha256(b''.join(data.split(b'\n')[i] + b'\n' for i in range(3))).hexdigest())")"
assert_eq "B1 verify" "ok" "$(verify)"
assert_eq "B1 prefix_lines = 3" "3" "$(field 3)"
assert_eq "B1 prefix_sha256 = SHA-256 of the first 3 lines' bytes incl. newlines" "$EXPECT_SHA" "$(field 4)"

tamper_case() {
  local label="$1" expr="$2" expected="${3:-prefix_mismatch}"
  bound_fixture "b-$label" 3 3
  edit_lines "$expr"
  assert_eq "B $label" "$expected" "$(verify)"
}
tamper_case "edit a legacy line" "lines[1] = lines[1].replace('pre-chain entry 1', 'TAMPERED')"
tamper_case "delete a legacy line" "del lines[1]"
tamper_case "insert a line inside the prefix" "lines.insert(2, '{\"event_type\": \"forged\"}')"
tamper_case "reorder legacy lines" "lines[0], lines[1] = lines[1], lines[0]"
tamper_case "prepend a forged line" "lines = ['{\"event_type\": \"forged\"}'] + lines"
tamper_case "insert a blank line in the prefix" "lines.insert(1, '')"
tamper_case "delete the whole prefix" "lines = lines[3:]"
tamper_case "whitespace-only change in a legacy line" "lines[0] = lines[0].replace(', ', ',', 1)"
tamper_case "edit a CHAINED line" "lines[4] = lines[4].replace('entry 2', 'TAMPERED')" "broken:6"
tamper_case "truncate the chain tail" "lines = lines[:-1]" "truncated"
tamper_case "delete every chained line, keep the prefix" "lines = lines[:3]" "truncated"

echo "[B2] deleting the whole log under a v2 checkpoint is 'missing'"
bound_fixture b2 2 2
rm -f "$WAIO_AUDIT_LOG"
assert_eq "B2 verify" "missing" "$(verify)"

echo "[B3] a final line without a trailing newline is part of the hashed bytes (whole-file prefix when no chain exists)"
fixture_reset b3
printf '%s\n%s' '{"event_type": "legacy_a"}' '{"event_type": "legacy_b"}' > "$WAIO_AUDIT_LOG"
read -r B3_LINES B3_SHA B3_START <<< "$(python3 "$CHAIN" prefix "$WAIO_AUDIT_LOG")"
assert_eq "B3 prefix_lines counts newline bytes only" "1" "$B3_LINES"
assert_eq "B3 no chain start" "0" "$B3_START"
assert_eq "B3 hash covers the unterminated last line too" "$(_sha "$WAIO_AUDIT_LOG")" "$B3_SHA"

echo
echo "=== C: atomic checkpoint writes and concurrent writers ==="

echo "[C1] no temporary checkpoint files are left behind after writes"
fixture_reset c1
write_n 5
assert_eq "C1 only the checkpoint in its directory" "checkpoint" "$(ls -A "$(dirname "$WAIO_AUDIT_LOG_CHECKPOINT")")"

echo "[C2] if the atomic replace cannot happen, the old checkpoint stays intact (never empty/partial) and the gap is reported loudly"
fixture_reset c2
write_n 2
C2_BEFORE="$(cpc)"
chmod 0555 "$(dirname "$WAIO_AUDIT_LOG_CHECKPOINT")"
C2_ERR="$(bash -c 'source security/lib.sh; audit_log test_event c2 1 W d allowed "while the state dir is read-only"' 2>&1 >/dev/null)"
chmod 0755 "$(dirname "$WAIO_AUDIT_LOG_CHECKPOINT")"
assert_eq "C2 checkpoint byte-for-byte unchanged" "$C2_BEFORE" "$(cpc)"
assert_contains "C2 writer warned that the checkpoint was not updated" "$C2_ERR" "checkpoint could not be updated"
assert_eq "C2 verify reports the gap (not ok, not no_checkpoint)" "checkpoint_mismatch" "$(verify)"

echo "[C3] the checkpoint writer refuses malformed content and leaves the file as it was"
fixture_reset c3
write_n 1
C3_BEFORE="$(cpc)"
RC=0; python3 "$CHAIN" write "$WAIO_AUDIT_LOG_CHECKPOINT" "1:not-a-hash" 2>/dev/null || RC=$?
assert_eq "C3 refused (exit 2)" "2" "$RC"
assert_eq "C3 checkpoint unchanged" "$C3_BEFORE" "$(cpc)"

echo "[C4] 12 concurrent writers on a bound (v2) log: chain stays valid and the prefix binding survives"
bound_fixture c4 3 1
P3="$(field 3)"; P4="$(field 4)"
for i in $(seq 1 12); do
  bash -c 'source security/lib.sh; audit_log test_event "c4-$1" 1 W d allowed "parallel $1"' _ "$i" &
done
wait
assert_eq "C4 verify" "ok" "$(verify)"
assert_eq "C4 still v2" "v2" "$(fmt)"
assert_eq "C4 prefix_lines preserved" "$P3" "$(field 3)"
assert_eq "C4 prefix_sha256 preserved" "$P4" "$(field 4)"
assert_eq "C4 no temp files left" "checkpoint" "$(ls -A "$(dirname "$WAIO_AUDIT_LOG_CHECKPOINT")")"

echo "[C5] --apply while another process holds the audit lock: gives up with 75, changes nothing"
fixture_reset c5
write_legacy 2
write_n 2
C5_BEFORE="$(cpc)"
mkdir -p "$WAIO_AUDIT_LOG_LOCK_DIR"
printf '%s\n' "$$" > "$WAIO_AUDIT_LOG_LOCK_DIR/holder.pid"
RC=0; ( export WAIO_AUDIT_LOG_LOCK_MAX_WAIT=2; apply_reviewed "c5" ) >/dev/null 2>&1 || RC=$?
rm -rf "$WAIO_AUDIT_LOG_LOCK_DIR"
assert_eq "C5 exit 75" "75" "$RC"
assert_eq "C5 checkpoint unchanged" "$C5_BEFORE" "$(cpc)"
assert_eq "C5 no backup taken" "absent" "$([ -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT" ] && echo present || echo absent)"

echo
echo "=== D: migration --check / --apply ==="

echo "[D1] --check is read-only and reports ELIGIBLE for a verifiable v1 log"
fixture_reset d1
write_legacy 3
write_n 2
LOG_BEFORE="$(sum_of "$WAIO_AUDIT_LOG")"; CP_BEFORE="$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
RC=0; D1_OUT="$("$MIGRATE" --check --show-prefix 2>&1)" || RC=$?
assert_eq "D1 exit 0" "0" "$RC"
assert_contains "D1 eligible" "$D1_OUT" "ELIGIBLE"
assert_contains "D1 shows every prefix line for review (line 3)" "$D1_OUT" "pre-chain entry 2"
assert_eq "D1 log unchanged" "$LOG_BEFORE" "$(sum_of "$WAIO_AUDIT_LOG")"
assert_eq "D1 checkpoint unchanged" "$CP_BEFORE" "$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
assert_eq "D1 no lock left, no backup made" "none" \
  "$([ -e "$WAIO_AUDIT_LOG_LOCK_DIR" ] || [ -e "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT" ] && echo some || echo none)"

apply_with_reviewed() {
  "$MIGRATE" --apply --confirm x --expect-prefix-lines "$RL" --expect-prefix-sha256 "$RS"
}

refusal_case() {
  # refusal_case LABEL SETUP_EXPR REASON CMD... -- SETUP_EXPR runs after a
  # legacy-2 + chain-2 v1 fixture, and RL/RS hold the prefix values a human
  # reviewed BEFORE it ran. The command must refuse (exit 1) with REASON on
  # stderr and leave log, checkpoint and backup root untouched.
  local label="$1" setup="$2" reason="$3"; shift 3
  fixture_reset "d-$label"
  write_legacy 2
  write_n 2
  read -r RL RS _ <<< "$(python3 "$CHAIN" prefix "$WAIO_AUDIT_LOG")"
  eval "$setup"
  local lb cb rc=0 err
  lb="$(sum_of "$WAIO_AUDIT_LOG")"; cb="$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
  err="$("$@" 2>&1 >/dev/null)" || rc=$?
  assert_eq "D refuse [$label] exit 1" "1" "$rc"
  assert_contains "D refuse [$label] reason" "$err" "$reason"
  assert_eq "D refuse [$label] log unchanged" "$lb" "$(sum_of "$WAIO_AUDIT_LOG")"
  assert_eq "D refuse [$label] checkpoint unchanged" "$cb" "$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
  assert_eq "D refuse [$label] no backup" "absent" "$([ -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT" ] && echo present || echo absent)"
}
refusal_case "check on a broken chain" "edit_lines \"lines[2] = lines[2].replace('entry 1', 'X')\"" \
  "NOT ELIGIBLE: checkpoint=v1 result=broken:4" "$MIGRATE" --check
refusal_case "apply without --confirm" ":" "needs --confirm" \
  "$MIGRATE" --apply --expect-prefix-lines 2 --expect-prefix-sha256 "$EMPTY_SHA"
refusal_case "apply without expectations" ":" "needs --expect-prefix-lines" "$MIGRATE" --apply --confirm x
refusal_case "apply: prefix changed after review" "edit_lines \"lines[0] = lines[0].replace('entry 0', 'X')\"" \
  "not the one that was reviewed" apply_with_reviewed
refusal_case "apply on a broken chain" "edit_lines \"lines[2] = lines[2].replace('entry 1', 'X')\"" \
  "integrity result is broken:4" apply_with_reviewed
refusal_case "apply on a truncated log" "edit_lines 'lines = lines[:-1]'" \
  "integrity result is truncated" apply_with_reviewed
refusal_case "apply on a checkpoint mismatch" "python3 $CHAIN write \$WAIO_AUDIT_LOG_CHECKPOINT \"2:$EMPTY_SHA\"" \
  "integrity result is checkpoint_mismatch" apply_with_reviewed
refusal_case "apply on an invalid checkpoint" "printf garbage > \$WAIO_AUDIT_LOG_CHECKPOINT" \
  "checkpoint format is invalid" apply_with_reviewed
refusal_case "apply with no checkpoint" "rm -f \$WAIO_AUDIT_LOG_CHECKPOINT" \
  "no checkpoint" apply_with_reviewed

echo "[D2] --apply on a reviewed, verifiable v1 log: v2, plain ok, verified backup, event recorded"
fixture_reset d2
write_legacy 3
write_n 2
LOG_BEFORE="$(sum_of "$WAIO_AUDIT_LOG")"; CP_BEFORE="$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
RC=0; apply_reviewed "d2 reviewed" >/dev/null 2>&1 || RC=$?
assert_eq "D2 exit 0" "0" "$RC"
assert_eq "D2 format" "v2" "$(fmt)"
assert_eq "D2 verify" "ok" "$(verify)"
BK="$(ls -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT"/*-apply-* 2>/dev/null | head -1)"
assert_eq "D2 one backup directory" "1" "$(ls -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT"/* 2>/dev/null | wc -l | tr -d ' ')"
assert_eq "D2 backup log is the pre-migration log" "$LOG_BEFORE" "$(sum_of "$BK/security-audit.jsonl")"
assert_eq "D2 backup checkpoint is the pre-migration (v1) checkpoint" "$CP_BEFORE" "$(sum_of "$BK/checkpoint")"
assert_eq "D2 manifest matches the copies" "ok" "$(cd "$BK" && python3 -c '
import hashlib
ok = all(hashlib.sha256(open(n, "rb").read()).hexdigest() == h for h, n in (l.split() for l in open("MANIFEST.sha256")))
print("ok" if ok else "bad")')"
assert_eq "D2 backup files are read-only" "400" "$(python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode))[2:])' "$BK/checkpoint")"
assert_contains "D2 audit_log_prefix_bound event recorded in the chain" "$(tail -1 "$WAIO_AUDIT_LOG")" '"event_type": "audit_log_prefix_bound"'
assert_eq "D2 the migration never rewrote the log (old content is a byte prefix of the new)" "yes" \
  "$(python3 -c 'import sys; a=open(sys.argv[1],"rb").read(); b=open(sys.argv[2],"rb").read(); print("yes" if b.startswith(a) else "no")' "$BK/security-audit.jsonl" "$WAIO_AUDIT_LOG")"

echo "[D3] --apply on an already-bound (v2) checkpoint is a no-op"
CP_BEFORE="$(cpc)"
RC=0; "$MIGRATE" --apply --confirm again --expect-prefix-lines 3 --expect-prefix-sha256 "$EMPTY_SHA" >/dev/null 2>&1 || RC=$?
assert_eq "D3 exit 0" "0" "$RC"
assert_eq "D3 checkpoint unchanged" "$CP_BEFORE" "$(cpc)"

echo "[D4] post-migration verification failure restores the v1 checkpoint byte-for-byte"
fixture_reset d4
write_legacy 2
write_n 2
CP_BEFORE="$(cpc)"
RC=0; ( export WAIO_AUDIT_MIGRATE_FAULT=post_verify; apply_reviewed d4 ) >/dev/null 2>&1 || RC=$?
assert_eq "D4 exit 1" "1" "$RC"
assert_eq "D4 v1 checkpoint restored exactly" "$CP_BEFORE" "$(cpc)"
assert_eq "D4 verify back to degraded" "ok:prefix_unbound" "$(verify)"
assert_eq "D4 no bound event recorded" "0" "$(grep -c audit_log_prefix_bound "$WAIO_AUDIT_LOG")"

echo "[D5] --show-prefix shows every line ESCAPED: a \\r, bidi or zero-width trick cannot make a tampered line display as something else"
fixture_reset d5
python3 -c "
import sys
with open(sys.argv[1], 'wb') as f:
    f.write(b'{\"event_type\": \"legacy_clean\", \"reason\": \"plain\"}\n')
    f.write(b'{\"event_type\": \"shutdown_triggered\", \"reason\": \"REAL\",\r\"note\": \"routine_heartbeat_ok\"}\n')
    f.write('{\"event_type\": \"legacy\", \"reason\": \"abc\u202edef\"}\n'.encode('utf-8'))
    f.write('{\"event_type\": \"legacy\", \"reason\": \"zero\u200bwidth\"}\n'.encode('utf-8'))
" "$WAIO_AUDIT_LOG"
write_n 1
RC=0; D5_OUT="$("$MIGRATE" --check --show-prefix 2>&1)" || RC=$?
assert_eq "D5 the spoof line is valid JSON, so the prefix is still eligible (the display is what must not lie)" "0" "$RC"
assert_eq "D5 no raw carriage return reaches the terminal" "0" "$(printf '%s' "$D5_OUT" | tr -cd '\r' | wc -c | tr -d ' ')"
assert_eq "D5 output is pure ASCII (no raw bidi / zero-width characters)" "yes" \
  "$(printf '%s' "$D5_OUT" | python3 -c 'import sys; d=sys.stdin.buffer.read(); print("yes" if all(b < 0x80 for b in d) else "no")')"
assert_contains "D5 the hidden part is visible, with the \\r shown escaped" "$D5_OUT" '"reason": "REAL",\r"note"'
assert_contains "D5 that line is marked" "$D5_OUT" '     2 ! {"event_type": "shutdown_triggered"'
assert_contains "D5 bidi override shown as \\u202e and marked" "$D5_OUT" '     3 ! {"event_type": "legacy", "reason": "abc\u202edef"}'
assert_contains "D5 zero-width space shown as \\u200b and marked" "$D5_OUT" '     4 ! {"event_type": "legacy", "reason": "zero\u200bwidth"}'
assert_contains "D5 a clean line is shown exactly and unmarked" "$D5_OUT" '     1   {"event_type": "legacy_clean", "reason": "plain"}'
assert_contains "D5 the reviewer is warned how many lines are suspect" "$D5_OUT" "WARNING: 3 prefix line(s) marked '!'"

echo
echo "=== E: --downgrade ==="

echo "[E1] v2 -> v1 round trip: downgrade, then re-apply"
bound_fixture e1 2 2
RC=0; "$MIGRATE" --downgrade --confirm "e1 rollback" >/dev/null 2>&1 || RC=$?
assert_eq "E1 downgrade exit 0" "0" "$RC"
assert_eq "E1 format v1" "v1" "$(fmt)"
assert_eq "E1 verify degraded" "ok:prefix_unbound" "$(verify)"
assert_contains "E1 downgrade recorded" "$(tail -1 "$WAIO_AUDIT_LOG")" '"event_type": "audit_log_prefix_unbound_downgrade"'
assert_eq "E1 downgrade backup taken" "1" "$(ls -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT"/*-downgrade-* 2>/dev/null | wc -l | tr -d ' ')"
RC=0; apply_reviewed "e1 re-apply" >/dev/null 2>&1 || RC=$?
assert_eq "E1 re-apply exit 0" "0" "$RC"
assert_eq "E1 verify ok again" "ok" "$(verify)"

echo "[E2] downgrade refuses without --confirm, and on a tampered (prefix_mismatch) log"
bound_fixture e2 2 2
CP_BEFORE="$(cpc)"
RC=0; "$MIGRATE" --downgrade >/dev/null 2>&1 || RC=$?
assert_eq "E2 no confirm -> exit 1" "1" "$RC"
edit_lines "lines[0] = lines[0].replace('entry 0', 'X')"
RC=0; "$MIGRATE" --downgrade --confirm x >/dev/null 2>&1 || RC=$?
assert_eq "E2 tampered -> exit 1 (downgrading must not hide the mismatch)" "1" "$RC"
assert_eq "E2 checkpoint unchanged" "$CP_BEFORE" "$(cpc)"
assert_eq "E2 still prefix_mismatch" "prefix_mismatch" "$(verify)"

echo "[E3] downgrade post-check failure puts the v2 checkpoint back; downgrade on v1 is a no-op"
bound_fixture e3 2 2
CP_BEFORE="$(cpc)"
RC=0; WAIO_AUDIT_MIGRATE_FAULT=post_verify "$MIGRATE" --downgrade --confirm x >/dev/null 2>&1 || RC=$?
assert_eq "E3 exit 1" "1" "$RC"
assert_eq "E3 checkpoint is v2 again" "v2" "$(fmt)"
assert_eq "E3 prefix binding fields unchanged" "$(printf '%s' "$CP_BEFORE" | cut -d: -f3-)" "$(field 3):$(field 4)"
assert_eq "E3 verify ok" "ok" "$(verify)"
assert_contains "E3 binding re-asserted after the aborted downgrade" "$(tail -1 "$WAIO_AUDIT_LOG")" '"event_type": "audit_log_prefix_bound"'
python3 "$CHAIN" write "$WAIO_AUDIT_LOG_CHECKPOINT" "$(field 1):$(field 2)"
assert_eq "E3 so a later strip to v1 is still caught (the aborted downgrade event does not excuse it)" "prefix_downgraded" "$(verify)"
fixture_reset e3b
write_legacy 1
write_n 1
CP_BEFORE="$(cpc)"
RC=0; "$MIGRATE" --downgrade --confirm x >/dev/null 2>&1 || RC=$?
assert_eq "E3 v1 downgrade exit 0" "0" "$RC"
assert_eq "E3 v1 unchanged" "$CP_BEFORE" "$(cpc)"

echo
echo "=== R: --restore-checkpoint ==="

echo "[R1] recovery: a failed migration left a current backup; the checkpoint is later damaged; restore brings it back"
fixture_reset r1
write_legacy 2
write_n 2
( export WAIO_AUDIT_MIGRATE_FAULT=post_verify; apply_reviewed r1 ) >/dev/null 2>&1
BK="$(ls -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT"/*-apply-* | head -1)"
printf 'garbage' > "$WAIO_AUDIT_LOG_CHECKPOINT"
assert_eq "R1 damaged checkpoint is reported" "checkpoint_invalid" "$(verify)"
RC=0; "$MIGRATE" --restore-checkpoint "$BK" --confirm "r1 recovery" >/dev/null 2>&1 || RC=$?
assert_eq "R1 restore exit 0" "0" "$RC"
BK_CP="$(cat "$BK/checkpoint")"
assert_eq "R1 checkpoint continues from the backup (exactly one more entry: the restore event)" "$(( ${BK_CP%%:*} + 1 ))" "$(field 1)"
assert_eq "R1 verify" "ok:prefix_unbound" "$(verify)"
assert_contains "R1 restore recorded" "$(tail -1 "$WAIO_AUDIT_LOG")" '"event_type": "audit_log_checkpoint_restored"'

echo "[R2] a stale backup (the log moved on) is refused and the current checkpoint is put back"
bound_fixture r2 2 2
BK="$(ls -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT"/*-apply-* | head -1)"
CP_BEFORE="$(cpc)"
RC=0; "$MIGRATE" --restore-checkpoint "$BK" --confirm "r2" >/dev/null 2>&1 || RC=$?
assert_eq "R2 exit 1" "1" "$RC"
assert_eq "R2 current checkpoint put back" "$CP_BEFORE" "$(cpc)"
assert_eq "R2 verify still ok" "ok" "$(verify)"

echo "[R3] a backup whose checkpoint does not match its manifest is refused; --confirm is required"
bound_fixture r3 2 2
BK="$(ls -d "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT"/*-apply-* | head -1)"
CP_BEFORE="$(cpc)"
RC=0; "$MIGRATE" --restore-checkpoint "$BK" >/dev/null 2>&1 || RC=$?
assert_eq "R3 no confirm -> exit 1" "1" "$RC"
chmod u+w "$BK/checkpoint"; printf '9:%s' "$EMPTY_SHA" > "$BK/checkpoint"
RC=0; "$MIGRATE" --restore-checkpoint "$BK" --confirm r3 >/dev/null 2>&1 || RC=$?
assert_eq "R3 tampered backup -> exit 1" "1" "$RC"
assert_eq "R3 checkpoint unchanged" "$CP_BEFORE" "$(cpc)"

echo
echo "=== K: stripping a v2 checkpoint back to v1 (downgrade attack) is detected ==="

strip_to_v1() { python3 "$CHAIN" write "$WAIO_AUDIT_LOG_CHECKPOINT" "$(field 1):$(field 2)"; }

echo "[K1] a brand-new chain's genesis line carries checkpoint_format v2 (chained evidence it was bound from the start)"
fixture_reset k1
write_n 2
assert_eq "K1 genesis marker" "v2" "$(python3 -c "import json; print(json.loads(open('$WAIO_AUDIT_LOG').readline()).get('checkpoint_format'))")"
assert_eq "K1 later lines carry no marker" "None" "$(python3 -c "import json; print(json.loads(open('$WAIO_AUDIT_LOG').read().splitlines()[1]).get('checkpoint_format'))")"

echo "[K2] fresh chain (empty prefix) stripped to v1 -> prefix_downgraded, even before anything is prepended"
strip_to_v1
assert_eq "K2 verify" "prefix_downgraded" "$(verify)"
edit_lines "lines = ['{\"event_type\": \"forged\"}'] + lines"
assert_eq "K2 + prepended line: still prefix_downgraded (not the quieter ok:prefix_unbound)" "prefix_downgraded" "$(verify)"

echo "[K3] migrated chain (audit_log_prefix_bound chained) stripped to v1 -> prefix_downgraded; a forged legacy-prefix edit does not hide it"
bound_fixture k3 2 2
assert_contains "K3 bound event is chained" "$(grep audit_log_prefix_bound "$WAIO_AUDIT_LOG")" '"stage": "audit_log_prefix_migrate"'
strip_to_v1
assert_eq "K3 verify" "prefix_downgraded" "$(verify)"
edit_lines "lines[0] = lines[0].replace('entry 0', 'TAMPERED')"
assert_eq "K3 + legacy edit: still prefix_downgraded" "prefix_downgraded" "$(verify)"

echo "[K4] a forged downgrade event in the UNCHAINED prefix does not count as evidence"
bound_fixture k4 2 2
strip_to_v1
edit_lines "lines = ['{\"event_type\": \"audit_log_prefix_unbound_downgrade\", \"stage\": \"audit_log_prefix_migrate\"}'] + lines"
assert_eq "K4 verify" "prefix_downgraded" "$(verify)"

echo "[K5] a chained event with the downgrade event_type but another stage does not count either"
bound_fixture k5 2 2
bash -c 'source security/lib.sh; audit_log audit_log_prefix_unbound_downgrade r other_stage W d allowed "not from the migration tool"'
strip_to_v1
assert_eq "K5 verify" "prefix_downgraded" "$(verify)"

echo "[K6] the legitimate --downgrade chains its event under the lock first, so the result is ok:prefix_unbound; re-binding then re-arms detection"
bound_fixture k6 2 2
"$MIGRATE" --downgrade --confirm "k6" >/dev/null 2>&1
assert_eq "K6 v1" "v1" "$(fmt)"
assert_eq "K6 verify" "ok:prefix_unbound" "$(verify)"
assert_contains "K6 downgrade event is the last chained line" "$(tail -1 "$WAIO_AUDIT_LOG")" '"event_type": "audit_log_prefix_unbound_downgrade"'
apply_reviewed "k6 rebind" >/dev/null 2>&1
assert_eq "K6 re-bound verify" "ok" "$(verify)"
strip_to_v1
assert_eq "K6 strip after re-binding -> prefix_downgraded" "prefix_downgraded" "$(verify)"

echo "[K7] prefix_downgraded is an alert: --apply refuses to re-bind over it, --check is NOT ELIGIBLE, the handler alerts every run, the dashboard says alert"
bound_fixture k7 2 2
strip_to_v1
CP_BEFORE="$(cpc)"
RC=0; ERR="$(apply_reviewed k7 2>&1 >/dev/null)" || RC=$?
assert_eq "K7 apply refused" "1" "$RC"
assert_contains "K7 apply reason" "$ERR" "integrity result is prefix_downgraded"
assert_eq "K7 checkpoint unchanged" "$CP_BEFORE" "$(cpc)"
RC=0; "$MIGRATE" --check >/dev/null 2>&1 || RC=$?
assert_eq "K7 check not eligible" "1" "$RC"
bash -c 'source security/lib.sh; _handle_audit_log_integrity_alert' >/dev/null 2>&1
bash -c 'source security/lib.sh; _handle_audit_log_integrity_alert' >/dev/null 2>&1
assert_eq "K7 two violation records" "2" "$(grep -c '"result": "prefix_downgraded"' "$WAIO_AUDIT_INTEGRITY_ALERTS")"
./dashboard/collect_status.sh >/dev/null 2>&1
assert_eq "K7 dashboard status" "alert" "$(python3 -c "import json; print(json.load(open('logs/waio-status-latest.json'))['audit_log_integrity']['status'])")"

echo "[K8] a pre-existing (never bound) v1 chain is NOT flagged: ok, and ok:prefix_unbound once something is prepended"
fixture_reset k8
write_pre_v2_chain 3
assert_eq "K8 verify" "ok" "$(verify)"
edit_lines "lines = ['{\"event_type\": \"legacy\"}'] + lines"
assert_eq "K8 + prepended line" "ok:prefix_unbound" "$(verify)"

echo
echo "=== F: alert handling ==="

alert() { bash -c 'source security/lib.sh; _handle_audit_log_integrity_alert' 2>&1 >/dev/null; }

echo "[F1] ok:prefix_unbound: one notice, recorded once to the side channel; no violation, nothing appended to the chain"
fixture_reset f1
write_legacy 2
write_n 2
LINES_BEFORE="$(wc -l < "$WAIO_AUDIT_LOG" | tr -d ' ')"
F1_ERR1="$(alert)"; F1_ERR2="$(alert)"; F1_ERR3="$(alert)"
assert_contains "F1 first run prints the notice" "$F1_ERR1" "ok:prefix_unbound"
assert_eq "F1 later runs are silent" "" "$F1_ERR2$F1_ERR3"
assert_eq "F1 exactly one prefix_unbound record" "1" "$(grep -c '"event_type": "audit_log_prefix_unbound"' "$WAIO_AUDIT_INTEGRITY_ALERTS")"
assert_eq "F1 no integrity_violation record" "0" "$(grep -c audit_log_integrity_violation "$WAIO_AUDIT_INTEGRITY_ALERTS")"
assert_eq "F1 chain not appended to" "$LINES_BEFORE" "$(wc -l < "$WAIO_AUDIT_LOG" | tr -d ' ')"
assert_eq "F1 still degraded (the notice did not change the state)" "ok:prefix_unbound" "$(verify)"

echo "[F2] verified ok: no record, no output"
bound_fixture f2 2 2
assert_eq "F2 silent" "" "$(alert)"
assert_eq "F2 no side-channel file" "absent" "$([ -f "$WAIO_AUDIT_INTEGRITY_ALERTS" ] && echo present || echo absent)"

echo "[F3] prefix_mismatch and checkpoint_invalid alert as violations, on every run"
bound_fixture f3 2 2
edit_lines "lines[0] = lines[0].replace('entry 0', 'X')"
F3_ERR="$(alert)"; alert >/dev/null
assert_contains "F3 warning names the result" "$F3_ERR" "prefix_mismatch"
assert_eq "F3 two violation records (not deduplicated)" "2" "$(grep -c '"result": "prefix_mismatch"' "$WAIO_AUDIT_INTEGRITY_ALERTS")"
assert_contains "F3 violation also chained into the main log" "$(grep audit_log_integrity_violation "$WAIO_AUDIT_LOG" | head -1)" "prefix_mismatch"
fixture_reset f3b
write_n 1
printf '' > "$WAIO_AUDIT_LOG_CHECKPOINT"
alert >/dev/null
assert_contains "F3 empty checkpoint alerts as checkpoint_invalid" "$(cat "$WAIO_AUDIT_INTEGRITY_ALERTS")" '"result": "checkpoint_invalid"'

echo "[F4] after migration the degraded notice stops applying: verified ok is silent"
fixture_reset f4
write_legacy 2
write_n 2
alert >/dev/null
apply_reviewed f4 >/dev/null 2>&1
assert_eq "F4 silent after migration" "" "$(alert)"
assert_eq "F4 still one historical notice, no violation" "1:0" \
  "$(grep -c audit_log_prefix_unbound "$WAIO_AUDIT_INTEGRITY_ALERTS"):$(grep -c audit_log_integrity_violation "$WAIO_AUDIT_INTEGRITY_ALERTS")"

echo
echo "=== G: dashboard visibility ==="

STATUS_PATH="logs/waio-status-latest.json"
ai_get() {
  python3 -c "
import json
d = json.load(open('$STATUS_PATH'))['audit_log_integrity']
print(json.dumps(d['$1']) if not isinstance(d['$1'], str) else d['$1'])" 2>/dev/null
}
collect() { ./dashboard/collect_status.sh >/dev/null 2>&1; }

echo "[G1] degraded (v1, legacy prefix): status degraded, migration pending, never 'verified'"
fixture_reset g1
write_legacy 2
write_n 2
collect
assert_eq "G1 result" "ok:prefix_unbound" "$(ai_get result)"
assert_eq "G1 status" "degraded" "$(ai_get status)"
assert_eq "G1 migration_pending" "true" "$(ai_get migration_pending)"
assert_eq "G1 prefix_bound" "false" "$(ai_get prefix_bound)"

echo "[G2] after migration: verified, prefix bound, nothing pending"
apply_reviewed g1 >/dev/null 2>&1
collect
assert_eq "G2 status" "verified" "$(ai_get status)"
assert_eq "G2 checkpoint_format" "v2" "$(ai_get checkpoint_format)"
assert_eq "G2 migration_pending" "false" "$(ai_get migration_pending)"

echo "[G3] tampered prefix: alert"
edit_lines "lines[0] = lines[0].replace('entry 0', 'X')"
collect
assert_eq "G3 result" "prefix_mismatch" "$(ai_get result)"
assert_eq "G3 status" "alert" "$(ai_get status)"

echo "[G4] collect_status.sh only reads: log and checkpoint unchanged by a collection"
fixture_reset g4
write_legacy 1
write_n 1
LOG_BEFORE="$(sum_of "$WAIO_AUDIT_LOG")"; CP_BEFORE="$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
collect
assert_eq "G4 log unchanged" "$LOG_BEFORE" "$(sum_of "$WAIO_AUDIT_LOG")"
assert_eq "G4 checkpoint unchanged" "$CP_BEFORE" "$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"

echo "[G5] dashboard/index.html renders the panel (Node + DOM stub)"
if command -v node >/dev/null 2>&1; then
  if node tests/dashboard_audit_integrity_ui_check.mjs >/dev/null 2>&1; then
    PASS=$((PASS + 1)); echo "  PASS: G5 dashboard_audit_integrity_ui_check.mjs"
  else
    FAIL=$((FAIL + 1)); FAILURES+=("G5 dashboard_audit_integrity_ui_check.mjs (run it directly for details)")
    echo "  FAIL: G5 dashboard_audit_integrity_ui_check.mjs"
  fi
else
  echo "  SKIP: G5 node not found on PATH"
fi

echo
echo "=== L: v1 prefix baseline (prefix_changed) ==="

base() { python3 "$CHAIN" baseline "$WAIO_AUDIT_INTEGRITY_ALERTS"; }
nbase() { grep -c '"event_type": "audit_log_prefix_baseline"' "$WAIO_AUDIT_INTEGRITY_ALERTS" 2>/dev/null || true; }
prepend_forged() {
  { echo '{"timestamp": "2026-01-01T00:00:00Z", "event_type": "shutdown_released", "decision": "allowed", "reason": "forged"}'
    cat "$WAIO_AUDIT_LOG"; } > "$WAIO_AUDIT_LOG.new" && cat "$WAIO_AUDIT_LOG.new" > "$WAIO_AUDIT_LOG" && rm -f "$WAIO_AUDIT_LOG.new"
}
cur_prefix() { python3 "$CHAIN" prefix "$WAIO_AUDIT_LOG" | cut -d' ' -f1-2; }

echo "[L1] a clean v1 log (empty prefix): the first verified run records an empty baseline, once, silently"
fixture_reset l1
write_pre_v2_chain 3
assert_eq "L1 no baseline before any handler run" "none" "$(base)"
L1_ERR="$(alert)"; alert >/dev/null
assert_eq "L1 handler silent" "" "$L1_ERR"
assert_eq "L1 empty baseline recorded" "0 $EMPTY_SHA" "$(base)"
assert_eq "L1 recorded exactly once" "1" "$(nbase)"
assert_eq "L1 still ok" "ok" "$(verify)"

echo "[L2] a forged line prepended to that clean v1 log: prefix_changed, alerts on EVERY run (master: broken:1; before: a one-time notice)"
prepend_forged
assert_eq "L2 verify" "prefix_changed" "$(verify)"
L2_ERR="$(alert)"; alert >/dev/null
assert_contains "L2 warning names the result" "$L2_ERR" "prefix_changed"
assert_eq "L2 two violation records (not deduplicated)" "2" "$(grep -c '"result": "prefix_changed"' "$WAIO_AUDIT_INTEGRITY_ALERTS")"
assert_eq "L2 no one-time notice instead" "0" "$(grep -c '"event_type": "audit_log_prefix_unbound"' "$WAIO_AUDIT_INTEGRITY_ALERTS")"
assert_contains "L2 violation chained into the main log" "$(grep audit_log_integrity_violation "$WAIO_AUDIT_LOG" | head -1)" "prefix_changed"
assert_eq "L2 the baseline was NOT moved to the forged prefix" "0 $EMPTY_SHA" "$(base)"
assert_eq "L2 still prefix_changed after the chained violation events" "prefix_changed" "$(verify)"

echo "[L3] a v1 log with a legacy prefix: edit / delete / insert / remove-all after the baseline is prefix_changed"
l3_case() {
  fixture_reset "l3-$1"
  write_legacy 3
  write_n 2
  alert >/dev/null
  edit_lines "$2"
  assert_eq "L3 $1" "prefix_changed" "$(verify)"
}
l3_case edit "lines[1] = lines[1].replace('entry 1', 'X')"
l3_case delete "del lines[1]"
l3_case insert "lines.insert(1, lines[0].replace('legacy-0', 'legacy-forged'))"
l3_case remove-all "del lines[0:3]"
l3_case reorder "lines[0], lines[1] = lines[1], lines[0]"
fixture_reset l3-untouched
write_legacy 3
write_n 2
alert >/dev/null
assert_eq "L3 untouched legacy prefix stays degraded, not an alert" "ok:prefix_unbound" "$(verify)"
assert_eq "L3 baseline = the 3-line prefix" "$(cur_prefix)" "$(base)"
write_n 1
assert_eq "L3 normal appends do not change the prefix" "ok:prefix_unbound" "$(verify)"

echo "[L4] limits (documented): trust on first use, and the baseline lives outside the chain"
fixture_reset l4
write_legacy 2
write_n 2
edit_lines "lines[0] = lines[0].replace('entry 0', 'X')"
assert_eq "L4 a change BEFORE the first baseline is not detectable" "ok:prefix_unbound" "$(verify)"
alert >/dev/null
assert_eq "L4 ... and becomes the baseline" "$(cur_prefix)" "$(base)"
edit_lines "lines[1] = lines[1].replace('entry 1', 'Y')"
assert_eq "L4 a later change is caught" "prefix_changed" "$(verify)"
rm -f "$WAIO_AUDIT_INTEGRITY_ALERTS"
assert_eq "L4 deleting the alerts file drops the baseline" "ok:prefix_unbound" "$(verify)"
L4_ERR="$(alert)"
assert_contains "L4 ... but the one-time notice shows again" "$L4_ERR" "ok:prefix_unbound"

echo "[L5] no baseline is recorded from a log that does not verify, nor for v2 / no checkpoint"
fixture_reset l5
write_pre_v2_chain 3
edit_lines "lines[1] = lines[1].replace('entry 1', 'X')"
alert >/dev/null
assert_eq "L5 broken log: no baseline" "none" "$(base)"
assert_contains "L5 baseline-init refuses it" "$(python3 "$CHAIN" baseline-init "$WAIO_AUDIT_INTEGRITY_ALERTS" "$WAIO_AUDIT_LOG" "$WAIO_AUDIT_LOG_CHECKPOINT")" "skip:broken:"
bound_fixture l5b 2 2
alert >/dev/null
assert_eq "L5 v2: no baseline" "none" "$(base)"
assert_eq "L5 baseline-init skips v2" "skip:v2" "$(python3 "$CHAIN" baseline-init "$WAIO_AUDIT_INTEGRITY_ALERTS" "$WAIO_AUDIT_LOG" "$WAIO_AUDIT_LOG_CHECKPOINT")"

echo "[L6] baseline records: the last WELL-FORMED one wins; garbage cannot erase or replace it"
fixture_reset l6
write_pre_v2_chain 2
alert >/dev/null
{ echo 'not json'
  echo '[1]'
  echo '{"event_type": "audit_log_prefix_baseline", "prefix_lines": true, "prefix_sha256": "'"$EMPTY_SHA"'"}'
  echo '{"event_type": "audit_log_prefix_baseline", "prefix_lines": -1, "prefix_sha256": "'"$EMPTY_SHA"'"}'
  echo '{"event_type": "audit_log_prefix_baseline", "prefix_lines": 5, "prefix_sha256": "XYZ"}'
  echo '{"event_type": "audit_log_prefix_baseline", "prefix_lines": "5", "prefix_sha256": "'"$EMPTY_SHA"'"}'
} >> "$WAIO_AUDIT_INTEGRITY_ALERTS"
assert_eq "L6 malformed records ignored; the valid one stands" "0 $EMPTY_SHA" "$(base)"
assert_eq "L6 log still ok" "ok" "$(verify)"
python3 "$CHAIN" baseline-append "$WAIO_AUDIT_INTEGRITY_ALERTS" 1 "$EMPTY_SHA" "test" >/dev/null
assert_eq "L6 a later well-formed record wins" "1 $EMPTY_SHA" "$(base)"
assert_eq "L6 ... and the unchanged empty prefix now differs from it" "prefix_changed" "$(verify)"
RC=0; python3 "$CHAIN" baseline-append "$WAIO_AUDIT_INTEGRITY_ALERTS" 1 "nothex" "test" >/dev/null 2>&1 || RC=$?
assert_eq "L6 baseline-append refuses a malformed sha" "1" "$RC"

echo "[L7] a v2 checkpoint ignores the baseline entirely"
bound_fixture l7 2 2
python3 "$CHAIN" baseline-append "$WAIO_AUDIT_INTEGRITY_ALERTS" 9 "$EMPTY_SHA" "test" >/dev/null
assert_eq "L7 v2 still ok" "ok" "$(verify)"

echo "[L8] migrate --check / --apply on prefix_changed: NOT eligible, nothing changed"
fixture_reset l8
write_legacy 2
write_n 2
alert >/dev/null
edit_lines "lines[0] = lines[0].replace('entry 0', 'X')"
CP_BEFORE="$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
RC=0; L8_OUT="$("$MIGRATE" --check 2>&1)" || RC=$?
assert_eq "L8 --check exits 1" "1" "$RC"
assert_contains "L8 --check says why" "$L8_OUT" "NOT ELIGIBLE: the legacy prefix differs from its recorded baseline"
assert_contains "L8 --check shows the recorded baseline" "$L8_OUT" "recorded baseline : 2 "
assert_contains "L8 --check points to --rebaseline" "$L8_OUT" "--rebaseline --confirm"
read -r L8_L L8_S <<< "$(cur_prefix)"
RC=0; "$MIGRATE" --apply --confirm t --expect-prefix-lines "$L8_L" --expect-prefix-sha256 "$L8_S" >/dev/null 2>&1 || RC=$?
assert_eq "L8 --apply refused" "1" "$RC"
assert_eq "L8 checkpoint unchanged" "$CP_BEFORE" "$(sum_of "$WAIO_AUDIT_LOG_CHECKPOINT")"
assert_eq "L8 still v1" "v1" "$(fmt)"

echo "[L9] --rebaseline: refusals, then an explained change accepted by a human, then migration"
RC=0; "$MIGRATE" --rebaseline --expect-prefix-lines "$L8_L" --expect-prefix-sha256 "$L8_S" >/dev/null 2>&1 || RC=$?
assert_eq "L9 refused without --confirm" "1" "$RC"
RC=0; "$MIGRATE" --rebaseline --confirm t >/dev/null 2>&1 || RC=$?
assert_eq "L9 refused without the reviewed prefix values" "1" "$RC"
RC=0; "$MIGRATE" --rebaseline --confirm t --expect-prefix-lines "$L8_L" --expect-prefix-sha256 "$EMPTY_SHA" >/dev/null 2>&1 || RC=$?
assert_eq "L9 refused when the prefix is not the reviewed one" "1" "$RC"
assert_eq "L9 refusals left the baseline alone" "1" "$(nbase)"
RC=0; L9_OUT="$("$MIGRATE" --rebaseline --confirm "explained in test" --expect-prefix-lines "$L8_L" --expect-prefix-sha256 "$L8_S" 2>&1)" || RC=$?
assert_eq "L9 accepted" "0" "$RC"
assert_eq "L9 new baseline = the current prefix" "$L8_L $L8_S" "$(base)"
assert_eq "L9 back to degraded, not an alert" "ok:prefix_unbound" "$(verify)"
assert_contains "L9 rebaseline chained into the main log" "$(grep audit_log_prefix_rebaselined "$WAIO_AUDIT_LOG")" "explained in test"
assert_contains "L9 a backup was taken" "$L9_OUT" "rebaseline"
assert_eq "L9 backup directory exists" "1" "$(find "$WAIO_AUDIT_MIGRATION_BACKUP_ROOT" -maxdepth 1 -name '*-rebaseline-*' | wc -l | tr -d ' ')"
RC=0; "$MIGRATE" --rebaseline --confirm t --expect-prefix-lines "$L8_L" --expect-prefix-sha256 "$L8_S" >/dev/null 2>&1 || RC=$?
assert_eq "L9 refused when there is nothing to rebaseline" "1" "$RC"
apply_reviewed l8 >/dev/null 2>&1
assert_eq "L9 then --apply binds it: v2" "v2" "$(fmt)"
assert_eq "L9 ... verified" "ok" "$(verify)"
fixture_reset l9b
write_pre_v2_chain 2
RC=0; "$MIGRATE" --rebaseline --confirm t --expect-prefix-lines 0 --expect-prefix-sha256 "$EMPTY_SHA" >/dev/null 2>&1 || RC=$?
assert_eq "L9 refused on a log that is not prefix_changed" "1" "$RC"
bound_fixture l9c 1 1
RC=0; "$MIGRATE" --rebaseline --confirm t --expect-prefix-lines 0 --expect-prefix-sha256 "$EMPTY_SHA" >/dev/null 2>&1 || RC=$?
assert_eq "L9 refused on a v2 checkpoint" "1" "$RC"

echo "[L10] dashboard: prefix_changed is an ALERT, never degraded"
fixture_reset l10
write_pre_v2_chain 2
alert >/dev/null
prepend_forged
collect
assert_eq "L10 result" "prefix_changed" "$(ai_get result)"
assert_eq "L10 status" "alert" "$(ai_get status)"
echo
echo "=== Summary: $PASS passed, $FAIL failed ==="
if [ "$FAIL" -gt 0 ]; then
  echo "Failures:"
  for f in "${FAILURES[@]}"; do echo "  - $f"; done
  exit 1
fi
exit 0
