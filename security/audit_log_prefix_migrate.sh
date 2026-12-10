#!/bin/bash
set -uo pipefail

# security/audit_log_prefix_migrate.sh -- binds the main audit log's
# legacy (pre-chaining) prefix to its checkpoint: v1 "count:hash" ->
# v2 "count:hash:prefix_lines:prefix_sha256". See ARCHITECTURE.md
# "Audit log legacy prefix binding" and security/audit_log_chain.py for
# the exact prefix definition.
#
# Never modifies the audit log itself. The only file it replaces is the
# checkpoint, atomically, while holding audit_log()'s own lock. Every
# mutating mode first copies the log and checkpoint to a fresh backup
# directory with a SHA-256 manifest, and re-verifies after the write,
# restoring the previous checkpoint if that check fails.
#
# Nothing here runs automatically. The intended sequence (a human, on the
# deployment itself):
#   1. --check [--show-prefix]       read-only; exits 1 if NOT eligible
#   2. a human reviews every prefix line --show-prefix prints
#   3. --apply --confirm "<reason>" --expect-prefix-lines N --expect-prefix-sha256 H
#      (N and H come from step 1; --apply refuses if the prefix changed)
#   4. verify_audit_log_integrity must now print plain "ok"
#   5. on trouble: --downgrade, or --restore-checkpoint <backup dir>
#
# Rolling the CODE back to a version from before v2 checkpoints: run
# --downgrade FIRST and confirm the result, then switch the code. Older
# code writing even one event against a v2 checkpoint breaks the chain
# for good (see ARCHITECTURE.md "Code rollback"). This also applies to a
# log this code started from scratch: it is v2 from its first line.
#
# prefix_changed (v1 only): the legacy prefix no longer matches the
# baseline recorded the first time the log verified. Not eligible for
# --apply. Investigate first (restore the log from a backup if it was
# tampered). Only if the change is explained, a human accepts it with
#   --rebaseline --confirm "<reason>" --expect-prefix-lines N --expect-prefix-sha256 H
# (N and H from --check), which records a new baseline and chains an
# audit_log_prefix_rebaselined event; then --check / --apply as above.
#
# Backups land in backups/audit-prefix-migration/ (gitignored) unless
# WAIO_AUDIT_MIGRATION_BACKUP_ROOT is set. Their manifests contain hashes
# of real evidence: keep them local, never publish them.
#
# Exit codes: 0 done / nothing to do, 1 refused or failed (checkpoint
# left as it was), 2 usage error, 75 audit lock not acquired.
#
# Test-only fault hook: WAIO_AUDIT_MIGRATE_FAULT=post_verify makes the
# post-write verification fail, to exercise the automatic restore. It can
# only make a migration fail, never succeed.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR" || exit 2
# shellcheck source=security/lib.sh
source security/lib.sh

CHAIN_PY="$SECURITY_LIB_DIR/audit_log_chain.py"
BACKUP_ROOT="${WAIO_AUDIT_MIGRATION_BACKUP_ROOT:-$SECURITY_LIB_DIR/../backups/audit-prefix-migration}"

usage() {
  sed -n '4,/^# only make a migration fail/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

MODE="check"; CONFIRM=""; EXPECT_LINES=""; EXPECT_SHA=""; SHOW_PREFIX="false"; RESTORE_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE="check" ;;
    --apply) MODE="apply" ;;
    --downgrade) MODE="downgrade" ;;
    --rebaseline) MODE="rebaseline" ;;
    --restore-checkpoint) MODE="restore"; RESTORE_DIR="${2:-}"; shift ;;
    --confirm) CONFIRM="${2:-}"; shift ;;
    --expect-prefix-lines) EXPECT_LINES="${2:-}"; shift ;;
    --expect-prefix-sha256) EXPECT_SHA="${2:-}"; shift ;;
    --show-prefix) SHOW_PREFIX="true" ;;
    -h|--help) usage ;;
    *) echo "[MIGRATE] unknown argument: $1" >&2; usage ;;
  esac
  shift
done

say() { echo "[MIGRATE] $*"; }
refuse() { echo "[MIGRATE] REFUSED: $*" >&2; exit 1; }

cp_format() { python3 "$CHAIN_PY" format "$AUDIT_LOG_CHECKPOINT"; }
cp_content() { cat "$AUDIT_LOG_CHECKPOINT" 2>/dev/null; }
cp_write() { python3 "$CHAIN_PY" write "$AUDIT_LOG_CHECKPOINT" "$1"; }
post_verify() {
  if [ "${WAIO_AUDIT_MIGRATE_FAULT:-}" = "post_verify" ]; then echo "fault_injected"; return; fi
  verify_audit_log_integrity
}

# prefix_info -> "<prefix_lines> <prefix_sha256> <chain_start_lineno|0>" or broken:N
prefix_info() { python3 "$CHAIN_PY" prefix "$SECURITY_AUDIT_LOG"; }

# make_backup LABEL -> prints the backup directory; non-zero on any failure.
make_backup() {
  local label="$1" dir
  dir="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-$label-$$"
  ( umask 077 && mkdir -p "$dir" ) || return 1
  cp -p "$SECURITY_AUDIT_LOG" "$dir/security-audit.jsonl" || return 1
  cp -p "$AUDIT_LOG_CHECKPOINT" "$dir/checkpoint" || return 1
  local f orig copy
  : > "$dir/MANIFEST.sha256" || return 1
  for f in security-audit.jsonl checkpoint; do
    case "$f" in
      checkpoint) orig="$(_sha256 < "$AUDIT_LOG_CHECKPOINT")" ;;
      *) orig="$(_sha256 < "$SECURITY_AUDIT_LOG")" ;;
    esac
    copy="$(_sha256 < "$dir/$f")"
    [ -n "$orig" ] && [ "$orig" = "$copy" ] || return 1
    printf '%s  %s\n' "$copy" "$f" >> "$dir/MANIFEST.sha256" || return 1
  done
  chmod 0400 "$dir/security-audit.jsonl" "$dir/checkpoint" "$dir/MANIFEST.sha256" 2>/dev/null || true
  echo "$dir"
}

LOCK_HELD="false"
take_lock() {
  _audit_log_lock_acquire || { echo "[MIGRATE] audit log lock not acquired (another writer is active) -- nothing changed" >&2; exit 75; }
  LOCK_HELD="true"
  trap 'drop_lock' EXIT
}
drop_lock() {
  if [ "$LOCK_HELD" = "true" ]; then _audit_log_lock_release; LOCK_HELD="false"; fi
}

# append_locked EVENT DECISION REASON -- one chained event written while
# THIS process holds the audit lock (audit_log() would wait on our own
# lock). Used for the binding evidence the verifier reads, so it lands in
# the same locked section as the checkpoint change it describes.
append_locked() {
  local ts au uid tt
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  au="$(id -un 2>/dev/null)" || au="unknown"
  uid="$(id -u 2>/dev/null)" || uid="unknown"
  tt="$(tty 2>/dev/null)" || tt="not a tty"
  _audit_log_append_locked "$ts" "$1" "n/a" "audit_log_prefix_migrate" "n/a" "n/a" "$2" "$3" \
    "$au" "$uid" "$tt" "${SSH_CONNECTION:-}"
}

# record EVENT DETAIL -- one chained event, after the lock is released.
record() {
  audit_log "$1" "n/a" "audit_log_prefix_migrate" "n/a" "n/a" "$2" "$3" \
    || say "WARNING: could not record $1 in the audit log (rc=$?); the checkpoint change itself is done"
}

[ -f "$SECURITY_AUDIT_LOG" ] || refuse "audit log not found: $SECURITY_AUDIT_LOG"
[ -f "$AUDIT_LOG_CHECKPOINT" ] || refuse "no checkpoint ($AUDIT_LOG_CHECKPOINT): nothing to bind against"

case "$MODE" in
  check)
    FORMAT="$(cp_format)"
    RESULT="$(verify_audit_log_integrity)"
    INFO="$(prefix_info)" || INFO="unavailable"
    say "checkpoint format : $FORMAT"
    say "integrity result  : $RESULT"
    [ "$FORMAT" = "v1" ] && say "recorded baseline : $(python3 "$CHAIN_PY" baseline "$AUDIT_LOG_INTEGRITY_ALERTS")"
    if [ "${INFO%% *}" != "$INFO" ]; then
      read -r P_LINES P_SHA P_START <<< "$INFO"
      say "prefix_lines      : $P_LINES"
      say "prefix_sha256     : $P_SHA"
      say "chain starts at   : line $P_START"
      if [ "$SHOW_PREFIX" = "true" ]; then
        say "--- prefix lines (review every one) ---"
        # Shown ESCAPED, never raw: JSON allows \r between tokens, and raw
        # \r, bidi overrides (U+202E ...) or zero-width characters would
        # let a tampered line display as something else on the reviewer's
        # terminal. Only printable ASCII is shown as-is; everything else
        # becomes \r, \t, \xNN or \uNNNN, and such lines are marked "!".
        python3 - "$SECURITY_AUDIT_LOG" "$P_LINES" <<'PY'
import sys

def esc(text):
    out = []
    for ch in text:
        o = ord(ch)
        if 0x20 <= o <= 0x7E:
            out.append(ch)
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o <= 0xFF:
            out.append("\\x%02x" % o)
        elif o <= 0xFFFF:
            out.append("\\u%04x" % o)
        else:
            out.append("\\U%08x" % o)
    return "".join(out)

data = open(sys.argv[1], "rb").read()
n = int(sys.argv[2])
flagged = 0
for i, raw in enumerate(data.split(b"\n")[:n], start=1):
    text = raw.decode("utf-8", "surrogateescape")
    shown = esc(text)
    mark = " "
    if shown != text:
        mark = "!"
        flagged += 1
    print("%6d %s %s" % (i, mark, shown))
if flagged:
    print("[MIGRATE] WARNING: %d prefix line(s) marked '!' contain control or non-ASCII "
          "characters, shown escaped. audit_log() never writes those raw; treat them as "
          "suspect and do not --apply until they are explained." % flagged)
PY
        say "--- end of prefix ---"
      fi
    else
      say "prefix            : $INFO"
    fi
    case "$FORMAT:$RESULT" in
      v2:ok) say "already bound (v2) -- nothing to migrate"; exit 0 ;;
      v1:ok|v1:ok:prefix_unbound)
        say "ELIGIBLE. After a human has reviewed every prefix line:"
        say "  $0 --apply --confirm \"<reason>\" --expect-prefix-lines $P_LINES --expect-prefix-sha256 $P_SHA"
        exit 0
        ;;
      v1:prefix_changed)
        echo "[MIGRATE] NOT ELIGIBLE: the legacy prefix differs from its recorded baseline (prefix_changed) -- stop; investigate with --show-prefix and restore the log from a backup if it was tampered. Only for an explained change: --rebaseline --confirm \"<reason>\" --expect-prefix-lines $P_LINES --expect-prefix-sha256 $P_SHA" >&2
        exit 1
        ;;
      *) echo "[MIGRATE] NOT ELIGIBLE: checkpoint=$FORMAT result=$RESULT -- stop; do not migrate (see ARCHITECTURE.md)" >&2; exit 1 ;;
    esac
    ;;

  apply)
    [ -n "$CONFIRM" ] || refuse "--apply needs --confirm \"<reason>\""
    [ -n "$EXPECT_LINES" ] && [ -n "$EXPECT_SHA" ] \
      || refuse "--apply needs --expect-prefix-lines and --expect-prefix-sha256 from a reviewed --check"
    take_lock
    FORMAT="$(cp_format)"
    [ "$FORMAT" = "v2" ] && { say "already bound (v2) -- nothing to do"; exit 0; }
    [ "$FORMAT" = "v1" ] || refuse "checkpoint format is $FORMAT, not v1"
    RESULT="$(verify_audit_log_integrity)"
    case "$RESULT" in ok|ok:prefix_unbound) ;; *) refuse "integrity result is $RESULT -- the log cannot be verified, so it will not be bound" ;; esac
    INFO="$(prefix_info)" || refuse "prefix scan failed: $INFO"
    read -r P_LINES P_SHA _ <<< "$INFO"
    [ "$P_LINES" = "$EXPECT_LINES" ] && [ "$P_SHA" = "$EXPECT_SHA" ] \
      || refuse "the prefix is not the one that was reviewed (now $P_LINES lines) -- run --check again"
    OLD="$(cp_content)"
    BACKUP="$(make_backup apply)" || refuse "backup failed -- nothing changed"
    NEW="$(python3 "$CHAIN_PY" bind "$OLD" "$SECURITY_AUDIT_LOG")" || refuse "could not compute the v2 checkpoint"
    cp_write "$NEW" || refuse "checkpoint write failed -- the old checkpoint is untouched (backup: $BACKUP)"
    AFTER="$(post_verify)"
    if [ "$AFTER" != "ok" ]; then
      cp_write "$OLD" && echo "[MIGRATE] FAILED: post-migration check was $AFTER; v1 checkpoint restored (backup: $BACKUP)" >&2 \
        || echo "[MIGRATE] FAILED: post-migration check was $AFTER AND the restore failed -- run --restore-checkpoint $BACKUP" >&2
      exit 1
    fi
    # Chained evidence of the binding (see audit_log_chain.py): without it a
    # later strip back to v1 would look like a log that was never bound.
    if ! append_locked "audit_log_prefix_bound" "bound" \
        "legacy prefix bound to the checkpoint ($P_LINES lines); reason: $CONFIRM; backup: $(basename "$BACKUP")"; then
      say "WARNING: bound, but the audit_log_prefix_bound event could not be chained -- a later strip of the binding would NOT be detected as prefix_downgraded; investigate why the log is not writable"
    fi
    drop_lock
    say "DONE: checkpoint is now v2 and verifies as $(verify_audit_log_integrity)"
    say "backup: $BACKUP (keep local; do not publish its manifest)"
    ;;

  rebaseline)
    [ -n "$CONFIRM" ] || refuse "--rebaseline needs --confirm \"<reason>\""
    [ -n "$EXPECT_LINES" ] && [ -n "$EXPECT_SHA" ] \
      || refuse "--rebaseline needs --expect-prefix-lines and --expect-prefix-sha256 from a reviewed --check"
    take_lock
    FORMAT="$(cp_format)"
    [ "$FORMAT" = "v1" ] || refuse "checkpoint format is $FORMAT -- the baseline is only used with a v1 checkpoint"
    RESULT="$(verify_audit_log_integrity)"
    [ "$RESULT" = "prefix_changed" ] \
      || refuse "integrity result is $RESULT -- --rebaseline only accepts an explained prefix_changed"
    INFO="$(prefix_info)" || refuse "prefix scan failed: $INFO"
    read -r P_LINES P_SHA _ <<< "$INFO"
    [ "$P_LINES" = "$EXPECT_LINES" ] && [ "$P_SHA" = "$EXPECT_SHA" ] \
      || refuse "the prefix is not the one that was reviewed (now $P_LINES lines) -- run --check again"
    BACKUP="$(make_backup rebaseline)" || refuse "backup failed -- nothing changed"
    python3 "$CHAIN_PY" baseline-append "$AUDIT_LOG_INTEGRITY_ALERTS" "$P_LINES" "$P_SHA" "$CONFIRM" >/dev/null \
      || refuse "could not record the new baseline -- nothing changed (backup: $BACKUP)"
    AFTER="$(post_verify)"
    case "$AFTER" in
      ok|ok:prefix_unbound) ;;
      *) echo "[MIGRATE] FAILED: after the new baseline the check is $AFTER -- the baseline record stays (append-only); investigate before anything else (backup: $BACKUP)" >&2; exit 1 ;;
    esac
    if ! append_locked "audit_log_prefix_rebaselined" "rebaselined" \
        "legacy prefix baseline replaced ($P_LINES lines); reason: $CONFIRM; backup: $(basename "$BACKUP")"; then
      say "WARNING: rebaselined, but the audit_log_prefix_rebaselined event could not be chained; investigate why the log is not writable"
    fi
    drop_lock
    say "DONE: new baseline recorded; the log now verifies as $(verify_audit_log_integrity)"
    say "backup: $BACKUP (keep local; do not publish its manifest)"
    say "next: --check --show-prefix, a human review, then --apply to bind the prefix for good"
    ;;

  downgrade)
    [ -n "$CONFIRM" ] || refuse "--downgrade needs --confirm \"<reason>\""
    take_lock
    FORMAT="$(cp_format)"
    [ "$FORMAT" = "v1" ] && { say "already v1 -- nothing to do"; exit 0; }
    [ "$FORMAT" = "v2" ] || refuse "checkpoint format is $FORMAT, not v2"
    RESULT="$(verify_audit_log_integrity)"
    [ "$RESULT" = "ok" ] || refuse "integrity result is $RESULT -- investigate before downgrading (or use --restore-checkpoint)"
    OLD="$(cp_content)"
    BACKUP="$(make_backup downgrade)" || refuse "backup failed -- nothing changed"
    # The downgrade event is chained FIRST (the checkpoint is still v2, so
    # this write carries the binding), then the checkpoint for that new
    # state is rewritten as v1. Without the event the verifier reports a v1
    # checkpoint on a bound chain as prefix_downgraded.
    append_locked "audit_log_prefix_unbound_downgrade" "downgraded" \
      "checkpoint returned to v1 (prefix unbound); reason: $CONFIRM; backup: $(basename "$BACKUP")" \
      || refuse "could not chain the downgrade event -- checkpoint left as v2 (backup: $BACKUP)"
    EVENTED="$(cp_content)"
    IFS=: read -r F1 F2 _ <<< "$EVENTED"
    if ! cp_write "$F1:$F2"; then
      append_locked "audit_log_prefix_bound" "bound" "downgrade aborted (checkpoint write failed); binding kept" || true
      refuse "checkpoint write failed -- checkpoint left as v2, binding re-asserted (backup: $BACKUP)"
    fi
    AFTER="$(post_verify)"
    case "$AFTER" in
      ok|ok:prefix_unbound) ;;
      *)
        # Put the v2 checkpoint back, then re-assert the binding so the
        # downgrade event above cannot later excuse a strip to v1.
        if cp_write "$EVENTED"; then
          append_locked "audit_log_prefix_bound" "bound" "downgrade aborted (post-check was $AFTER); binding kept" || true
          echo "[MIGRATE] FAILED: post-downgrade check was $AFTER; v2 checkpoint restored and binding re-asserted (backup: $BACKUP)" >&2
        else
          echo "[MIGRATE] FAILED: post-downgrade check was $AFTER AND the restore failed -- run --restore-checkpoint $BACKUP" >&2
        fi
        exit 1
        ;;
    esac
    drop_lock
    say "DONE: checkpoint is v1 again ($AFTER)"
    say "backup: $BACKUP (keep local; do not publish its manifest)"
    ;;

  restore)
    [ -n "$CONFIRM" ] || refuse "--restore-checkpoint needs --confirm \"<reason>\""
    [ -n "$RESTORE_DIR" ] && [ -f "$RESTORE_DIR/checkpoint" ] && [ -f "$RESTORE_DIR/MANIFEST.sha256" ] \
      || refuse "not a backup directory: $RESTORE_DIR"
    WANT="$(awk '$2 == "checkpoint" {print $1}' "$RESTORE_DIR/MANIFEST.sha256")"
    HAVE="$(_sha256 < "$RESTORE_DIR/checkpoint")"
    [ -n "$WANT" ] && [ "$WANT" = "$HAVE" ] || refuse "backup checkpoint does not match its manifest"
    take_lock
    OLD="$(cp_content)"
    cp_write "$(cat "$RESTORE_DIR/checkpoint")" || refuse "checkpoint write failed -- current checkpoint untouched"
    AFTER="$(post_verify)"
    case "$AFTER" in
      ok|ok:prefix_unbound) ;;
      *)
        # The log has moved on since the backup (or is damaged): the
        # backed-up checkpoint no longer describes it. Put back what was there.
        cp_write "$OLD" && echo "[MIGRATE] FAILED: restored checkpoint verifies as $AFTER (log changed since the backup?); previous checkpoint put back" >&2 \
          || echo "[MIGRATE] FAILED: restored checkpoint verifies as $AFTER AND putting back the previous one failed" >&2
        exit 1
        ;;
    esac
    drop_lock
    record "audit_log_checkpoint_restored" "restored" "checkpoint restored from backup $(basename "$RESTORE_DIR"); reason: $CONFIRM"
    say "DONE: checkpoint restored from $(basename "$RESTORE_DIR") ($AFTER)"
    ;;
esac
exit 0
