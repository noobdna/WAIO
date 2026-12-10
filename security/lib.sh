#!/bin/bash
# security/lib.sh -- WAIO Data Loss Prevention / Emergency Shutdown layer.
# Sourced by waio.sh and every worker that makes a real outbound
# connection (SSH or HTTP). Not executable on its own.
#
# Threat model, stated honestly: WAIO is a single-operator local bash
# tool, not a sandboxed multi-tenant system. This layer is a cooperative
# choke point every current outbound call already goes through -- it
# stops an unauthorized destination, an oversized payload, or a
# credential-shaped string in worker output from silently going out
# to the real network. It does not (and cannot, from within bash) stop
# an attacker who has already replaced these library functions
# themselves, or who bypasses this file's call sites entirely; it is
# defense in depth on top of the existing dispatch path, not a sandbox
# or a network-level firewall. See ARCHITECTURE.md's DLP/Emergency
# Shutdown phase entry for the full threat-model discussion.
#
# Fail-closed: any error resolving the allowlist, any destination not
# explicitly listed, any payload/output anomaly -> deny and trip
# Emergency Shutdown. Nothing here ever logs a secret's actual value,
# a credential, or full payload/response content -- only metadata
# (destination, decision, reason, size counts). See audit_log below.

SECURITY_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# WAIO_SHUTDOWN_LOCK: test-isolation override, same pattern as
# WAIO_AUDIT_LOG below. Unset (the default) resolves to the exact same
# path this has always been -- zero behavior change for any existing
# caller. Added so test fixtures can exercise trigger/recover/
# reconciliation logic against a throwaway lock file without ever
# touching this deployment's real security/state/SHUTDOWN.lock.
SHUTDOWN_LOCK="${WAIO_SHUTDOWN_LOCK:-$SECURITY_LIB_DIR/state/SHUTDOWN.lock}"
SECURITY_AUDIT_LOG="${WAIO_AUDIT_LOG:-$SECURITY_LIB_DIR/../logs/security-audit.jsonl}"
# WAIO_EGRESS_ALLOWLIST: same test-isolation override pattern as
# WAIO_SHUTDOWN_LOCK/WAIO_AUDIT_LOG above -- unset (the default)
# resolves to the exact same path this has always been.
EGRESS_ALLOWLIST="${WAIO_EGRESS_ALLOWLIST:-$SECURITY_LIB_DIR/egress_allowlist.conf}"
MAX_PAYLOAD_BYTES="${WAIO_MAX_PAYLOAD_BYTES:-100000}"
# Audit-log tamper-evidence state (Red Team finding #3, 2026-09-13) --
# see verify_audit_log_integrity() below for what these are used for.
AUDIT_LOG_CHECKPOINT="${WAIO_AUDIT_LOG_CHECKPOINT:-$SECURITY_LIB_DIR/state/.audit_log_chain_checkpoint}"
AUDIT_LOG_INTEGRITY_ALERTS="${WAIO_AUDIT_INTEGRITY_ALERTS:-$SECURITY_LIB_DIR/state/.audit_log_integrity_alerts.jsonl}"
AUDIT_LOG_LOCK_DIR="${WAIO_AUDIT_LOG_LOCK_DIR:-$SECURITY_LIB_DIR/state/.audit_log.lock}"
# AUDIT_LOG_LOCK_MAX_WAIT_ITERATIONS: how many 0.1s polls
# _audit_log_lock_acquire below spends waiting on a lock it has
# correctly declined to steal (Phase 65's PID-liveness check) before
# giving up. On give-up audit_log() now fails closed: the event is
# diverted to AUDIT_LOG_INTEGRITY_ALERTS, never appended unlocked -- see that
# function's own header for the residual-risk rationale (Phase 67
# hardening). Default 150 (15s, up from the original 50/5s) --
# overridable so a future caller/test can tune it without another code
# change. Unset (the default) still comfortably covers every real
# concurrency level in this codebase (I10's 12-way test, any realistic
# "+"-joined orchestrate group).
AUDIT_LOG_LOCK_MAX_WAIT_ITERATIONS="${WAIO_AUDIT_LOG_LOCK_MAX_WAIT:-150}"

mkdir -p "$(dirname "$SHUTDOWN_LOCK")" "$(dirname "$SECURITY_AUDIT_LOG")" "$(dirname "$AUDIT_LOG_CHECKPOINT")" 2>/dev/null || true

# DuCoPA (Dual Control Plane Architecture) Guardian Control Plane --
# separate from this file's own Main Control Plane DLP layer above (see
# ARCHITECTURE.md Phase 30-39 and security/guardian.sh's own header for
# the boundary between the two). Sourced here, once, so every existing
# `source security/lib.sh` call site (waio.sh and every worker) gets
# guardian_* functions for free with no other file needing a new source
# line. Depends on audit_log() above, so must be sourced after it.
source "$SECURITY_LIB_DIR/guardian.sh"

# _sha256 -- prints the SHA-256 of stdin as a bare lowercase hex
# digest. macOS (this repo's own dev machine, "750") ships `shasum -a
# 256`; Linux (CI's ubuntu-latest) ships `sha256sum` -- tries the
# former first, falls back to the latter.
_sha256() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  else
    sha256sum | awk '{print $1}'
  fi
}

# _audit_log_lock_acquire / _audit_log_lock_release -- a portable
# (works identically on macOS and Linux, no `flock` dependency) mutual-
# exclusion lock around audit_log()'s own read-checkpoint ->
# append-line -> write-checkpoint sequence below. `mkdir` is atomic on
# every POSIX filesystem (fails if the directory already exists) --
# the standard portable shell-scripting lock primitive. Needed because
# workers/orchestrate_worker.sh legitimately runs several worker
# subprocesses concurrently (Phase 13's "+"-joined parallel groups) --
# each is a separate process sourcing this file independently, so two
# audit_log() calls landing at the same moment is a real, expected
# condition here, not a hypothetical. Without this lock, two racing
# callers could both read the same "previous line's hash" and each
# append a line claiming to follow it -- verify_audit_log_integrity()
# below would then (wrongly) report that as a broken/tampered chain. A
# stale lock (its owner crashed mid-update, never released it) is
# stolen after 5s rather than hanging every future dispatch forever --
# but see the PID-liveness check below (Phase 65): age alone is not
# proof of staleness.
#
# Phase 65 hardening -- a second, distinct concurrency bug found via
# tests/audit_log_integrity_test.sh's own I10 (12 concurrent audit_log()
# calls, an intermittent ~1-in-3 "broken:N" failure, reproduced both
# with and without unrelated changes present, so clearly pre-existing):
# age-only staleness detection can steal the lock out from under a
# holder that is still legitimately working, not crashed -- exactly the
# same class of race this whole mechanism exists to prevent (two
# processes both read the same prev_hash, both append as if they're the
# sole writer). Under enough concurrent contenders, individual critical
# sections (each spawning at least one python3 subprocess) can plausibly
# run long enough to cross the 5s age threshold even though the holder
# is still active -- at which point a waiter would previously steal the
# lock mid-use. Fixed by additionally recording the holder's PID inside
# the lock directory and only reclaiming when that PID is no longer
# alive (`kill -0`, portable identically on macOS and Linux, no /proc
# dependency) -- age alone now only ever triggers the liveness check,
# never an unconditional steal. A missing/unreadable PID file (e.g. a
# lock held by a process that crashed between mkdir and writing it)
# falls back to the pre-existing age-only behavior -- never LESS safe
# than before this phase, only stricter when the information is
# available. Because the lock directory now holds a file, both this
# function's steal path and _audit_log_lock_release below use `rm -rf`
# instead of the old `rmdir` (which only removes empty directories).
#
# Phase 67 hardening -- the residual risk Phase 65 explicitly left open:
# even with the liveness check above, a waiter that correctly declines
# to steal from a genuinely-still-working holder still gives up after
# its own retry budget (AUDIT_LOG_LOCK_MAX_WAIT_ITERATIONS polls) and
# lets audit_log() proceed WITHOUT the lock -- the one path that can
# still, in principle, reproduce the original race. Widened from 50
# iterations (5s) to 150 (15s), tripling the margin against exactly
# that scenario, with no change to the lock's design/mechanism: same
# `mkdir` primitive, same liveness-gated steal. (Superseded 2026-11-05:
# the unlocked fallback is gone -- audit_log() fails closed on give-up,
# see audit_log() and tests/audit_log_fail_closed_test.sh.) Deliberately not a redesign -- see ARCHITECTURE.md
# Phase 67 for why a bigger structural change (e.g. `flock`, a
# different fallback contract for `audit_log()` itself) was not pursued
# here.
# _waio_mkdir_lock_acquire LOCK_DIR MAX_WAIT_ITERATIONS -- Phase 70:
# extracted from what used to be _audit_log_lock_acquire's own inline
# body, so a second, independent lock (security/guardian.sh's own
# critical-event counter, see that file's own header) can reuse this
# exact already-hardened mechanism instead of either a hand-rolled
# duplicate or sharing audit_log()'s own lock (which would serialize
# two otherwise-unrelated subsystems against each other for no
# reason). Behavior is byte-for-byte what _audit_log_lock_acquire
# already had: portable mkdir-based mutual exclusion, Phase 65's
# PID-liveness-gated steal (age alone is never enough), Phase 67's
# widened, caller-supplied retry budget. Returns 0 once the caller may
# proceed (having recorded its own PID in LOCK_DIR/holder.pid), or 1 if
# it gave up waiting on a lock it correctly declined to steal.
#
# Ownership and steal serialization (tests/mkdir_lock_ownership_test.sh):
# - Each successful acquire writes a random owner token to LOCK_DIR/owner
#   and remembers it in this shell; _waio_mkdir_lock_release removes the
#   lock only while that token is still the one on disk. Release used to
#   be unconditional, so a holder whose lock had already been taken from
#   it deleted the NEXT holder's lock -- one wrong steal cascaded into
#   more double-holding. A shell that never acquired (cross-process
#   cleanup, as tests and operators use it) keeps the old unconditional
#   removal; a shell whose acquire gave up removes nothing.
# - A stale lock is only removed while holding LOCK_DIR.steal (mkdir), and
#   only if it is still stale once that is held. Two waiters that both
#   judged the same dead-holder lock stealable used to both remove it:
#   the second one deleted the first one's freshly re-acquired lock. A
#   steal mutex older than 5s (its stealer died mid-steal) is removed.
_waio_mkdir_lock_acquire() {
  local lock_dir="$1" max_wait="$2" waited=0
  local token_var="_WAIO_LOCK_TOKEN_${lock_dir//[!A-Za-z0-9]/_}"
  local token=""
  token="$(od -An -N8 -tx1 /dev/urandom 2>/dev/null)" || token=""
  token="$$.${token//[!0-9a-f]/}.$RANDOM"
  # Ownership is the exclusive (O_EXCL, bash noclobber) creation of
  # LOCK_DIR/owner, not mkdir's exit status: uutils mkdir 0.10 (Ubuntu
  # 26.04) checks then creates and reports success to two concurrent
  # callers. The steal mutex is claimed the same way.
  # (tests/mkdir_lock_nonexclusive_mkdir_test.sh)
  while ! { mkdir "$lock_dir" 2>/dev/null && ( set -C; printf '%s' "$token" > "$lock_dir/owner" ) 2>/dev/null; }; do
    if [ -d "$lock_dir" ] && _waio_mkdir_lock_is_stale "$lock_dir"; then
      if mkdir "$lock_dir.steal" 2>/dev/null && ( set -C; : > "$lock_dir.steal/owner" ) 2>/dev/null; then
        _waio_mkdir_lock_is_stale "$lock_dir" && { rm -rf "$lock_dir" 2>/dev/null || true; }
        rm -rf "$lock_dir.steal" 2>/dev/null || true
        continue
      elif [ "$(_waio_mkdir_lock_age "$lock_dir.steal")" -gt 5 ]; then
        rm -rf "$lock_dir.steal" 2>/dev/null || true
        continue
      fi
    fi
    waited=$((waited + 1))
    if [ "$waited" -gt "$max_wait" ]; then
      printf -v "$token_var" '%s' "-"
      return 1
    fi
    sleep 0.1
  done
  printf '%s' "$$" > "$lock_dir/holder.pid" 2>/dev/null || true
  printf -v "$token_var" '%s' "$token"
  return 0
}

_waio_mkdir_lock_release() {
  local lock_dir="$1" mine owner=""
  local token_var="_WAIO_LOCK_TOKEN_${lock_dir//[!A-Za-z0-9]/_}"
  mine="${!token_var:-}"
  unset "$token_var"
  if [ -n "$mine" ]; then
    { IFS= read -r owner < "$lock_dir/owner"; } 2>/dev/null || true
    [ "$owner" = "$mine" ] || return 0
  fi
  rm -rf "$lock_dir" 2>/dev/null || true
}

# _waio_mkdir_lock_age DIR -- seconds since DIR's mtime; 0 when the mtime
# cannot be read (see the unreadable-mtime note below).
_waio_mkdir_lock_age() {
  local lock_dir="$1" lock_mtime now
  # stat -f means "print mtime with this format" on macOS/BSD, but
  # "print FILESYSTEM status" (entirely different, and takes no %m
  # format spec) on Linux/GNU -- it does not error there, it just
  # silently succeeds with unrelated multi-line output, so the
  # naive `stat -f ... || stat -c ...` fallback never triggers on
  # Linux (confirmed in CI, 2026-09-16: this broke stale-lock
  # detection under real concurrent writers -- only 1 of 12 landed).
  # Try BSD form, then GNU form, and validate each result is
  # actually a bare integer before trusting it.
  now="$(date +%s)" || now=0
  lock_mtime="$(stat -f %m "$lock_dir" 2>/dev/null)"
  case "$lock_mtime" in
    ''|*[!0-9]*) lock_mtime="$(stat -c %Y "$lock_dir" 2>/dev/null)" ;;
  esac
  # Unreadable mtime (typically: the directory vanished between the
  # -d test and stat, i.e. the previous holder just released) means
  # staleness cannot be established -- treat it as fresh. Falling
  # back to 0 made age "seconds since 1970", so a lock that a third
  # process had just re-acquired, before writing holder.pid, was
  # deleted and taken: two holders at once.
  # (tests/mkdir_lock_unreadable_mtime_test.sh)
  case "$lock_mtime" in
    ''|*[!0-9]*) lock_mtime="$now" ;;
  esac
  echo $((now - lock_mtime))
}

# _waio_mkdir_lock_is_stale LOCK_DIR -- 0 if LOCK_DIR is older than 5s
# AND its recorded holder is missing or no longer alive (age alone is
# never enough, Phase 65).
_waio_mkdir_lock_is_stale() {
  local lock_dir="$1" holder_pid=""
  [ "$(_waio_mkdir_lock_age "$lock_dir")" -gt 5 ] || return 1
  holder_pid="$(cat "$lock_dir/holder.pid" 2>/dev/null)" || holder_pid=""
  case "$holder_pid" in
    ''|*[!0-9]*) holder_pid="" ;;
  esac
  [ -z "$holder_pid" ] || ! kill -0 "$holder_pid" 2>/dev/null
}

_audit_log_lock_acquire() {
  _waio_mkdir_lock_acquire "$AUDIT_LOG_LOCK_DIR" "$AUDIT_LOG_LOCK_MAX_WAIT_ITERATIONS"
}

_audit_log_lock_release() {
  _waio_mkdir_lock_release "$AUDIT_LOG_LOCK_DIR"
}

# _audit_log_record_refusal ATTEMPTED_EVENT RUN_ID DESTINATION REASON
# A permissive action was REFUSED because its audit event could not be
# chained (fail-closed). Records the refusal itself on the alerts side
# channel (permissive_action_refused), so the durable trail shows what
# was denied -- the diverted record alone would only show the attempted
# "allowed"/"cleared"/"pending" decision. Never fails.
_audit_log_record_refusal() {
  local ts=""
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)" || ts="unknown"
  local rec=""
  rec="$(python3 -c "
import json, sys
a = sys.argv[1:]
print(json.dumps({'timestamp': a[0], 'event_type': 'permissive_action_refused',
                  'attempted_event_type': a[1], 'run_id': a[2], 'destination': a[3], 'reason': a[4]}))
" "$ts" "$1" "${2:-unknown}" "${3:-n/a}" "${4:-}" 2>/dev/null)" || rec=""
  if [ -z "$rec" ]; then
    rec="$(printf '{"timestamp": "%s", "event_type": "permissive_action_refused", "attempted_event_type": "%s"}' "$ts" "${1//[^A-Za-z0-9_.:-]/_}")"
  fi
  printf '%s\n' "$rec" >> "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null || true
  return 0
}

# _audit_log_divert_lock_timeout TS EVENT_TYPE RUN_ID STAGE WORKER DESTINATION
#   DECISION REASON ACTOR_USER ACTOR_UID ACTOR_TTY ACTOR_SSH_CONNECTION
# audit_log()'s fail-closed path: the lock could not be acquired within
# AUDIT_LOG_LOCK_MAX_WAIT_ITERATIONS, so the event is recorded (as one
# JSON line, the same metadata-only fields audit_log() would have
# chained) to AUDIT_LOG_INTEGRITY_ALERTS instead of the chained log.
# The chained log and its checkpoint are not touched. Never fails.
_audit_log_divert_lock_timeout() {
  echo "[WAIO] WARNING: audit log lock not acquired within its wait budget -- event_type=$2 NOT appended to $SECURITY_AUDIT_LOG (fail-closed); recorded to $AUDIT_LOG_INTEGRITY_ALERTS as audit_log_lock_timeout" >&2 || true
  local rec=""
  rec="$(python3 -c "
import json, sys
a = sys.argv[1:]
print(json.dumps({
    'timestamp': a[0],
    'event_type': 'audit_log_lock_timeout',
    'attempted_event_type': a[1],
    'run_id': a[2], 'stage': a[3], 'worker': a[4], 'destination': a[5],
    'decision': a[6], 'reason': a[7],
    'actor_user': a[8], 'actor_uid': a[9], 'actor_tty': a[10],
    'actor_ssh_connection': a[11] or None,
}))
" "$@" 2>/dev/null)" || rec=""
  if [ -z "$rec" ]; then
    rec="$(printf '{"timestamp": "%s", "event_type": "audit_log_lock_timeout", "attempted_event_type": "%s"}' "$1" "${2//[^A-Za-z0-9_.:-]/_}")"
  fi
  printf '%s\n' "$rec" >> "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null || true
  return 0
}

# audit_log EVENT_TYPE RUN_ID STAGE WORKER DESTINATION DECISION REASON
# Appends one JSON line. Every argument here must be metadata only --
# never a secret value, credential, or raw payload/response body.
#
# Actor attribution (added alongside the recovery-hardening work): every
# call site's own 7-argument signature is unchanged -- these fields are
# captured automatically from the OS environment of whichever process
# calls audit_log, never supplied by the caller, so none of the existing
# 12 call sites (security/lib.sh itself, security/recover.sh,
# security/generate_ssh_guardian_config.sh) needed to change.
#   actor_user            -- OS username of the process writing this event
#   actor_uid              -- its numeric uid
#   actor_tty              -- controlling tty, or "not a tty" (cron/launchd/
#                             a forced SSH command with no pty all land here)
#   actor_ssh_connection   -- $SSH_CONNECTION if this process is running
#                             inside an SSH session, else null. Useful
#                             signal (not proof) for telling a genuine
#                             Guardian SSH recovery apart from a local
#                             operator invoking --guardian-confirm
#                             directly: WAIO and Takomachi run as the
#                             same local user, so actor_user alone can't
#                             distinguish them (see ARCHITECTURE.md Phase
#                             32) -- this field is not a new auth
#                             mechanism, it is only recorded, never
#                             checked/enforced by any gate.
#
# Tamper-evidence chaining (Red Team finding #3, 2026-09-13): each line
# also carries 'prev_hash', the SHA-256 of the immediately preceding
# line's own exact text ('genesis' for the very first line ever
# written). After a successful append, this line's own hash is
# recorded in AUDIT_LOG_CHECKPOINT (a separate small file -- see
# verify_audit_log_integrity() below, which walks the whole log and
# recomputes this chain to detect an edited/deleted/reordered past
# line or a truncated/replaced tail). A failed append (the log file or
# its directory is not writable) is detected and reported here
# synchronously, not inferred later -- see the AUDIT_LOG_INTEGRITY_ALERTS
# side-channel write below, which exists specifically so a report can
# still be made durable even when the main log itself cannot be
# written to.
audit_log() {
  local event_type="$1" run_id="$2" stage="$3" worker="$4" destination="$5" decision="$6" reason="$7"
  local ts actor_user actor_uid actor_tty actor_ssh_connection
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  actor_user="$(id -un 2>/dev/null)" || actor_user="unknown"
  actor_uid="$(id -u 2>/dev/null)" || actor_uid="unknown"
  actor_tty="$(tty 2>/dev/null)" || actor_tty="not a tty"
  actor_ssh_connection="${SSH_CONNECTION:-}"

  # Fail closed on lock timeout: never append to the chained log (or move
  # its checkpoint) without the lock. An unlocked append can read the same
  # prev_hash as the holder and fork the chain. The event is not dropped:
  # it goes, whole, to the AUDIT_LOG_INTEGRITY_ALERTS side channel as
  # audit_log_lock_timeout, and audit_log returns 75 (EX_TEMPFAIL) so the
  # caller knows the event was NOT chained (a held lock whose append
  # fails returns 74). Callers split by direction:
  #   - permissive actions (egress_allowed, recovery clears, Guardian
  #     approve/release, ssh_guardian apply) write an event FIRST
  #     with `if ! audit_log ...` (the decision itself, or a *_started
  #     intent whose outcome event follows the effect) and do not act when
  #     it is not chained (fail-closed);
  #   - restrictive/informational actions (shutdown, deny, quarantine,
  #     detection, notices, and the ssh_guardian rollback recovery path)
  #     call `audit_log ... || true` and proceed, so a
  #     stuck audit lock can never stop a defence (fail-safe), and set -e
  #     callers (waio.sh) are not aborted.
  # The wait budget is unchanged (AUDIT_LOG_LOCK_MAX_WAIT_ITERATIONS x 0.1s,
  # default 150 = ~15s, WAIO_AUDIT_LOG_LOCK_MAX_WAIT to override); no extra
  # retry layer is added, so the shutdown path is never slowed further.
  # (tests/audit_log_fail_closed_test.sh, tests/audit_log_permissive_gate_test.sh)
  if ! _audit_log_lock_acquire; then
    _audit_log_divert_lock_timeout "$ts" "$event_type" "$run_id" "$stage" "$worker" "$destination" "$decision" "$reason" \
      "$actor_user" "$actor_uid" "$actor_tty" "$actor_ssh_connection"
    return 75   # EX_TEMPFAIL: diverted, NOT chained -- permissive callers must not proceed
  fi
  local rc_append=0
  _audit_log_append_locked "$ts" "$event_type" "$run_id" "$stage" "$worker" "$destination" "$decision" "$reason" \
    "$actor_user" "$actor_uid" "$actor_tty" "$actor_ssh_connection" || rc_append=$?
  _audit_log_lock_release
  # 74 (EX_IOERR): the lock was held but the event could not be appended
  # (unwritable log, full disk, JSON build failure). Not chained, so
  # permissive gates must not pass (restrictive callers use || true).
  return "$rc_append"
}

# _audit_log_append_locked TS EVENT_TYPE RUN_ID STAGE WORKER DESTINATION
#   DECISION REASON ACTOR_USER ACTOR_UID ACTOR_TTY ACTOR_SSH_CONNECTION
# The body of audit_log(): append one chained line and move the
# checkpoint. THE CALLER MUST ALREADY HOLD the audit lock -- audit_log()
# above, or security/audit_log_prefix_migrate.sh, which has to record its
# binding events in the same locked section as the checkpoint change it
# makes. Returns 0, or 74 when nothing was appended.
_audit_log_append_locked() {
  local ts="$1" event_type="$2" run_id="$3" stage="$4" worker="$5" destination="$6" decision="$7" reason="$8"
  local actor_user="$9" actor_uid="${10}" actor_tty="${11}" actor_ssh_connection="${12}"

  # Checkpoint formats (security/audit_log_chain.py): v1 "count:hash"
  # (legacy prefix NOT bound) or v2 "count:hash:prefix_lines:prefix_sha256".
  # The prefix fields are frozen once the chain has started, so a v2
  # checkpoint just carries them forward. This writer never upgrades v1 to
  # v2 -- that is security/audit_log_prefix_migrate.sh's job, run by a
  # human. The one exception is a brand-new chain (no checkpoint, empty or
  # absent log): its prefix is provably empty, so it starts as v2 with
  # prefix_lines=0 and the SHA-256 of zero bytes, and its genesis line
  # carries "checkpoint_format": "v2" -- chained evidence that this chain
  # was bound from the start, so stripping the checkpoint back to v1 later
  # is detected (prefix_downgraded). An unparseable checkpoint restarts
  # from genesis exactly as before (verify reports it).
  local checkpoint_content="" checkpoint_count=0 prev_hash="genesis" prefix_suffix="" genesis_marker=""
  if [ -f "$AUDIT_LOG_CHECKPOINT" ]; then
    checkpoint_content="$(cat "$AUDIT_LOG_CHECKPOINT" 2>/dev/null)" || checkpoint_content=""
  fi
  local cp_f1="" cp_f2="" cp_f3="" cp_f4="" cp_extra=""
  IFS=: read -r cp_f1 cp_f2 cp_f3 cp_f4 cp_extra <<< "$checkpoint_content" || true
  case "$cp_f1" in
    ''|*[!0-9]*) checkpoint_count=0 ;;
    *)
      checkpoint_count="$cp_f1"
      prev_hash="$cp_f2"
      # Carried verbatim; audit_log_chain.py's write refuses anything that
      # is not a well-formed v1/v2 value, so garbage here fails loudly.
      [ -z "$cp_f3$cp_f4$cp_extra" ] || prefix_suffix=":$cp_f3:$cp_f4${cp_extra:+:$cp_extra}"
      ;;
  esac
  if [ ! -f "$AUDIT_LOG_CHECKPOINT" ] && [ ! -s "$SECURITY_AUDIT_LOG" ]; then
    prefix_suffix=":0:$(printf '' | _sha256)"
    genesis_marker="v2"
  fi

  local line
  line="$(python3 -c "
import json, sys
print(json.dumps({
    'timestamp': sys.argv[1],
    'event_type': sys.argv[2],
    'run_id': sys.argv[3],
    'stage': sys.argv[4],
    'worker': sys.argv[5],
    'destination': sys.argv[6],
    'decision': sys.argv[7],
    'reason': sys.argv[8],
    'actor_user': sys.argv[9],
    'actor_uid': sys.argv[10],
    'actor_tty': sys.argv[11],
    'actor_ssh_connection': sys.argv[12] or None,
    **({'checkpoint_format': sys.argv[14]} if sys.argv[14] else {}),
    'prev_hash': sys.argv[13],
}))
" "$ts" "$event_type" "$run_id" "$stage" "$worker" "$destination" "$decision" "$reason" \
    "$actor_user" "$actor_uid" "$actor_tty" "$actor_ssh_connection" "$prev_hash" "$genesis_marker")" || line=""

  local write_ok="false"
  if [ -n "$line" ] && printf '%s\n' "$line" >> "$SECURITY_AUDIT_LOG" 2>/dev/null; then
    write_ok="true"
    local new_hash="" new_count=$((checkpoint_count + 1))
    new_hash="$(printf '%s' "$line" | _sha256)" || new_hash=""
    if [ -n "$new_hash" ]; then
      # Atomic replace (temp file + fsync + rename): a crash mid-write can
      # never leave an empty or partial checkpoint, which used to read as
      # "no checkpoint" and silently drop the protection.
      python3 "$SECURITY_LIB_DIR/audit_log_chain.py" write "$AUDIT_LOG_CHECKPOINT" \
        "$new_count:$new_hash$prefix_suffix" 2>/dev/null \
        || echo "[WAIO] WARNING: audit log checkpoint could not be updated ($AUDIT_LOG_CHECKPOINT) -- the next integrity check will report a mismatch" >&2 || true
    fi
  else
    echo "[WAIO] WARNING: failed to write audit log entry to $SECURITY_AUDIT_LOG (event_type=$event_type) -- the audit trail is incomplete, or the log is not writable" >&2 || true
    printf '{"timestamp": "%s", "event_type": "audit_log_write_failed", "attempted_event_type": "%s", "destination": "%s"}\n' \
      "$ts" "$event_type" "$destination" >> "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null || true
  fi

  [ "$write_ok" = "true" ] || return 74
  return 0
}

# verify_audit_log_integrity -- walks the entire audit log, recomputing
# the prev_hash chain audit_log() writes above, and compares the final
# state to AUDIT_LOG_CHECKPOINT. Prints exactly one word/token to
# stdout, never fails the calling script:
#   ok                   -- checkpoint (if any) matches the log exactly
#   ok:no_checkpoint      -- a log with content exists, but no
#                            checkpoint to verify it against (e.g. a
#                            log from before this feature existed)
#   missing               -- a checkpoint exists (entries were written)
#                            but the log file itself is now gone
#   unwritable            -- the log file/its directory can't be
#                            written to right now
#   broken:N               -- line N's own prev_hash doesn't match the
#                            hash of line N-1's actual text -- a past
#                            line was edited, deleted, or reordered
#   truncated              -- the file has fewer lines than the
#                            checkpoint recorded
#   checkpoint_mismatch     -- line count matches, or the file is
#                            longer, but the final line's hash doesn't
#                            match what the checkpoint recorded (the
#                            tail was replaced, or lines were appended
#                            outside of audit_log()'s own lock-protected
#                            path)
#   ok:prefix_unbound       -- the chain verifies, but the checkpoint is
#                            the old v1 format and the log has a legacy
#                            prefix, so nothing protects that prefix.
#                            NOT the same as ok: a degraded state until
#                            security/audit_log_prefix_migrate.sh binds it
#   prefix_mismatch         -- v2 checkpoint, and the legacy prefix's line
#                            count or SHA-256 no longer matches it (a
#                            prefix line was edited, added, removed or
#                            reordered, or lines were prepended)
#   prefix_downgraded       -- v1 checkpoint, but the chain itself records
#                            that the prefix was bound (genesis line
#                            "checkpoint_format": "v2", or a chained
#                            audit_log_prefix_bound event not followed by
#                            a chained audit_log_prefix_unbound_downgrade):
#                            the binding was stripped without the tool
#   prefix_changed          -- v1 checkpoint, and the legacy prefix differs
#                            from the baseline recorded the first time
#                            this log verified (last valid
#                            audit_log_prefix_baseline record in
#                            AUDIT_LOG_INTEGRITY_ALERTS): a prefix line
#                            was edited, removed or prepended -- also
#                            to a log whose prefix was empty. Alerts.
#                            Trust-on-first-use, and the baseline lives
#                            outside the chain; a v2 checkpoint is the
#                            real fix
#   checkpoint_invalid      -- the checkpoint exists but is neither v1 nor
#                            v2 (including empty / partially written)
# Legacy prefix (PR #250): leading JSON-object lines with no prev_hash
# key (written before chaining existed) are skipped and not counted; the
# first line with prev_hash must be 'genesis'. After that, a line without
# prev_hash is broken:N. Any line that is not a JSON object is broken:N.
# The prefix is integrity-protected only once a v2 checkpoint binds it;
# see ARCHITECTURE.md "Audit log legacy prefix binding".
# This is tamper-EVIDENCE, not tamper-PREVENTION or authentication: an
# attacker with write access to both the log and the checkpoint can, in
# principle, recompute a fully self-consistent fake chain from scratch.
# It raises the bar against exactly the class of bypass Red Team
# finding #3 identified (delete SHUTDOWN.lock, don't touch the audit
# log at all, or edit/remove only the one incriminating line) -- see
# ARCHITECTURE.md for the full discussion of what this does and does
# not prove, and tests/audit_log_integrity_test.sh for the tamper
# scenarios this is verified against.
verify_audit_log_integrity() {
  if [ ! -f "$SECURITY_AUDIT_LOG" ]; then
    if [ -f "$AUDIT_LOG_CHECKPOINT" ]; then echo "missing"; else echo "ok"; fi
    return 0
  fi

  local writable="true"
  if [ ! -w "$SECURITY_AUDIT_LOG" ] || [ ! -w "$(dirname "$SECURITY_AUDIT_LOG")" ]; then
    writable="false"
  fi

  if [ ! -f "$AUDIT_LOG_CHECKPOINT" ]; then
    if [ "$writable" = "false" ]; then echo "unwritable"; else echo "ok:no_checkpoint"; fi
    return 0
  fi

  # Chain walk, prefix binding and checkpoint parsing all live in
  # security/audit_log_chain.py (one implementation, shared with
  # security/audit_log_prefix_migrate.sh). A checkpoint that is neither
  # v1 nor v2 -- including an empty one -- is checkpoint_invalid, no longer
  # ok:no_checkpoint: a damaged checkpoint must not read as "never had one".
  local result="broken:unknown"
  result="$(python3 "$SECURITY_LIB_DIR/audit_log_chain.py" verify "$SECURITY_AUDIT_LOG" "$AUDIT_LOG_CHECKPOINT" "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null)" \
    || result="broken:unknown"
  [ -n "$result" ] || result="broken:unknown"

  if [ "$writable" = "false" ]; then
    case "$result" in ok|ok:prefix_unbound) result="unwritable" ;; esac
  fi
  echo "$result"
}

# _handle_audit_log_integrity_alert -- calls verify_audit_log_integrity()
# and, on anything other than "ok"/"ok:no_checkpoint"/"ok:prefix_unbound"
# (the last is recorded once as a degraded notice, see below), raises a loud
# stderr warning and records the alert to AUDIT_LOG_INTEGRITY_ALERTS (a
# small side-channel file, deliberately DISTINCT from the main audit
# log -- chosen specifically so a "the main log is gone/broken/
# unwritable" finding still leaves a durable record even when the main
# log itself cannot be trusted or written to), plus, best-effort, an
# audit_log_integrity_violation event in the main log itself if it is
# currently writable (this permanently marks the point in the chain
# where the violation was noticed, going forward). Purely advisory --
# never blocks or exits, same `|| true` discipline as
# _reconcile_recovery_audit, for the same set -euo pipefail reasons
# (this is called from waio.sh, which runs with -e).
_handle_audit_log_integrity_alert() {
  local result="check_failed"
  result="$(verify_audit_log_integrity)" || result="check_failed"
  # v1 only: record the legacy prefix baseline the first time the log
  # verifies (an empty prefix included), from the same bytes the recorder
  # verifies itself. Afterwards any change to the prefix -- edit, delete,
  # or a forged line prepended to a log that had none -- is
  # prefix_changed and alerts below on every run, not just a one-time
  # notice. See audit_log_chain.py "Prefix baseline".
  case "$result" in
    ok|ok:prefix_unbound)
      python3 "$SECURITY_LIB_DIR/audit_log_chain.py" baseline-init \
        "$AUDIT_LOG_INTEGRITY_ALERTS" "$SECURITY_AUDIT_LOG" "$AUDIT_LOG_CHECKPOINT" >/dev/null 2>&1 || true
      ;;
  esac
  case "$result" in
    ok|ok:no_checkpoint) return 0 ;;
    ok:prefix_unbound)
      # Degraded, not violated: the chain verifies but a legacy prefix is
      # unbound until a human runs security/audit_log_prefix_migrate.sh.
      # Recorded ONCE to the side channel (deduplicated on event type) so
      # every waio.sh/recover.sh run does not re-alert or append a chained
      # violation event; the dashboard keeps showing it as DEGRADED with
      # migration pending for as long as it lasts.
      if ! grep -q '"event_type": "audit_log_prefix_unbound"' "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null; then
        local ts_u=""
        ts_u="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || true
        echo "[WAIO] NOTICE: audit log legacy prefix is not integrity-protected (ok:prefix_unbound) -- run security/audit_log_prefix_migrate.sh --check, then have a human review it (shown once)" >&2 || true
        printf '{"timestamp": "%s", "event_type": "audit_log_prefix_unbound", "result": "ok:prefix_unbound", "migration_pending": true}\n' "$ts_u" \
          >> "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null || true
      fi
      return 0
      ;;
  esac

  local ts=""
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || true
  echo "[WAIO] WARNING: audit log integrity check failed ($result) -- $SECURITY_AUDIT_LOG may have been deleted, modified, truncated, or made unwritable outside of audit_log()'s own path" >&2 || true
  printf '{"timestamp": "%s", "event_type": "audit_log_integrity_violation", "result": "%s"}\n' "$ts" "$result" \
    >> "$AUDIT_LOG_INTEGRITY_ALERTS" 2>/dev/null || true
  audit_log "audit_log_integrity_violation" "n/a" "reconciliation" "n/a" "n/a" "detected" "audit log integrity check result: $result" || true
  return 0
}

# is_shutdown_active -- true (exit 0) iff Emergency Shutdown is tripped.
is_shutdown_active() {
  [ -f "$SHUTDOWN_LOCK" ]
}

# trigger_shutdown REASON [RUN_ID] [STAGE] [WORKER] [DESTINATION]
# Idempotent: the first trip wins, its lock file is never overwritten by
# a later one (so the original cause stays recorded). Always logs an
# audit event, even if shutdown was already active.
#
# Optional auto-notification: if WAIO_AUTO_NOTIFY=1 is set in the
# environment, security/notify_shutdown.sh is fired (backgrounded,
# output discarded) on the first trip only -- never on a redundant
# trigger_shutdown call while already active, matching the idempotent
# semantics above. Unset (the default) is byte-for-byte the same
# behavior this function has always had; every existing test relies on
# that default and none of them set this variable. The backgrounded,
# redirected invocation cannot alter this function's own return value,
# timing, or output, so callers' existing contracts are unaffected
# either way. See ARCHITECTURE.md's notify_shutdown.sh auto-notify
# entry for what was and wasn't verified about this path.
#
# Optional auto-dashboard-refresh: same shape, same first-trip-only
# guard, a separate opt-in variable (WAIO_AUTO_DASHBOARD_REFRESH=1).
# When set, dashboard/collect_status.sh and
# dashboard/build_incident_history.sh (both already-existing,
# unmodified, read-only data generators -- reused as-is, not
# reimplemented) are run in one backgrounded subshell, sequentially, so
# the Dashboard's JSON snapshots reflect this real incident without a
# human having to remember to re-run them by hand. Backgrounded and
# fully output-redirected, exactly like the notify path above -- cannot
# alter this function's return value, timing, or output either. Unset
# (the default) is byte-for-byte unchanged from before this addition.
trigger_shutdown() {
  local reason="$1" run_id="${2:-unknown}" stage="${3:-unknown}" worker="${4:-unknown}" destination="${5:-unknown}"
  # Generation counter, bumped on EVERY trigger (first trip or re-trigger):
  # recover.sh compares it across its audit wait, so a shutdown requested
  # while a recovery waits for the audit lock is never silently cleared.
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)" "$run_id" >> "$SHUTDOWN_LOCK.triggers" 2>/dev/null || true
  if [ ! -f "$SHUTDOWN_LOCK" ]; then
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    {
      echo "reason: $reason"
      echo "run_id: $run_id"
      echo "stage: $stage"
      echo "worker: $worker"
      echo "destination: $destination"
      echo "triggered_at: $ts"
    } > "$SHUTDOWN_LOCK"
    if [ "${WAIO_AUTO_NOTIFY:-}" = "1" ]; then
      ("$SECURITY_LIB_DIR/notify_shutdown.sh" >/dev/null 2>&1 &)
    fi
    if [ "${WAIO_AUTO_DASHBOARD_REFRESH:-}" = "1" ]; then
      ("$SECURITY_LIB_DIR/../dashboard/collect_status.sh" >/dev/null 2>&1
       "$SECURITY_LIB_DIR/../dashboard/build_incident_history.sh" >/dev/null 2>&1) &
    fi
    # Optional DuCoPA Guardian mirror: same opt-in, first-trip-only shape
    # as the two blocks above -- unset (the default) is byte-for-byte
    # unchanged from before this addition. Sets the Guardian's own state
    # directly (guardian_set_state, not guardian_request_waio_shutdown) --
    # we are already inside trigger_shutdown, which is about to write
    # SHUTDOWN_LOCK itself, so calling guardian_request_waio_shutdown here
    # would call back into trigger_shutdown a second time (harmless, since
    # its own first-trip guard would skip re-writing the lock, but it
    # would still append a second redundant shutdown_triggered audit
    # line). guardian_set_state is the pure setter with no such call-back.
    # Under the Guardian transition lock, like every other state write:
    # otherwise a notify that read the old state before this write lands
    # its lower state over SHUTDOWN afterwards (G78).
    if [ "${WAIO_AUTO_GUARDIAN_NOTIFY:-}" = "1" ]; then
      _guardian_transition_begin "$run_id"
      guardian_set_state "SHUTDOWN" "mirrors real shutdown: $reason" "$run_id" "waio-dlp" || true
      _guardian_transition_end
    fi
  fi
  audit_log "shutdown_triggered" "$run_id" "$stage" "$worker" "$destination" "denied" "$reason" || true  # restrictive: proceed (fail-safe)
}

# egress_check HOST PORT [RUN_ID] [STAGE] [WORKER]
# Returns 0 (allowed) or 1 (denied -- and trips Emergency Shutdown).
# Call this immediately before the real ssh/curl call it is guarding,
# never earlier -- it must be the last thing that can stop that call.
egress_check() {
  local host="$1" port="$2" run_id="${3:-unknown}" stage="${4:-unknown}" worker="${5:-unknown}"
  local destination="$host:$port"

  if is_shutdown_active; then
    audit_log "egress_denied" "$run_id" "$stage" "$worker" "$destination" "denied" "shutdown already active" || true  # restrictive
    return 1
  fi

  if [ ! -f "$EGRESS_ALLOWLIST" ]; then
    trigger_shutdown "egress allowlist missing: $EGRESS_ALLOWLIST" "$run_id" "$stage" "$worker" "$destination"
    return 1
  fi

  local allowed="false" a_host a_port a_label
  while IFS='|' read -r a_host a_port a_label; do
    case "$a_host" in ""|\#*) continue ;; esac
    if [ "$a_host" = "$host" ] && { [ "$a_port" = "$port" ] || [ "$a_port" = "*" ]; }; then
      allowed="true"
      break
    fi
  done < "$EGRESS_ALLOWLIST"

  if [ "$allowed" != "true" ]; then
    trigger_shutdown "egress destination not in allowlist: $destination" "$run_id" "$stage" "$worker" "$destination"
    return 1
  fi

  # Permissive decision: granted only if it is chained first (fail-closed).
  # A diverted write (audit lock not acquired) denies this one request; it
  # does NOT trigger a shutdown -- the restrictive outcome is "not allowed".
  if ! audit_log "egress_allowed" "$run_id" "$stage" "$worker" "$destination" "allowed" "matched egress_allowlist.conf"; then
    echo "[WAIO] egress to $destination DENIED: the allow decision could not be written to the chained audit log (fail-closed)" >&2 || true
    _audit_log_record_refusal "egress_allowed" "$run_id" "$destination" "allow decision not chained (audit lock timeout or write failure)"
    return 1
  fi
  return 0
}

# payload_size_check PAYLOAD [RUN_ID] [STAGE] [WORKER] [DESTINATION]
# Flags an anomalously large outbound payload (a bulk-exfiltration
# shape) before it is sent. Logs only the byte count, never the payload.
payload_size_check() {
  local payload="$1" run_id="${2:-unknown}" stage="${3:-unknown}" worker="${4:-unknown}" destination="${5:-unknown}"
  local size
  size="$(printf '%s' "$payload" | wc -c | tr -d ' ')"
  if [ "$size" -gt "$MAX_PAYLOAD_BYTES" ]; then
    trigger_shutdown "payload size anomaly: ${size} bytes exceeds limit ${MAX_PAYLOAD_BYTES}" "$run_id" "$stage" "$worker" "$destination"
    return 1
  fi
  return 0
}

# secret_leak_check OUTPUT_TEXT [RUN_ID] [STAGE] [WORKER] [DESTINATION]
# Pattern-based (shape, not value) scan for common credential formats in
# worker output before it is printed/forwarded. Never logs the matched
# text -- only that a match occurred.
secret_leak_check() {
  local output="$1" run_id="${2:-unknown}" stage="${3:-unknown}" worker="${4:-unknown}" destination="${5:-unknown}"
  if printf '%s' "$output" | grep -qE '(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)'; then
    trigger_shutdown "potential credential-shaped string detected in worker output" "$run_id" "$stage" "$worker" "$destination"
    return 1
  fi
  return 0
}

# shell_quote VALUE -- prints VALUE wrapped in POSIX single-quotes,
# with every embedded single quote escaped as '\'' -- the one escape
# sequence that round-trips correctly through ANY POSIX-compatible
# shell (bash, dash, zsh, ksh alike), unlike bash's own `printf '%q'`,
# which emits bash-specific $'...' ANSI-C quoting a non-bash remote
# login shell would not understand.
#
# Exists because some workers (workers/rpi_worker.sh) must embed an
# untrusted request string into a command line that is sent over SSH
# and re-parsed by a REMOTE shell: `ssh host arg...` always joins its
# trailing arguments into one string and hands it to the remote user's
# login shell for parsing -- there is no way to avoid that one layer of
# re-parsing while still invoking a named remote script with an
# argument over plain `ssh`. shell_quote makes that one unavoidable
# re-parse safe: however the quoted output is embedded into a larger
# command string, the shell that re-parses it always treats it as one
# inert argument, never as additional shell syntax (Red Team finding
# #1, 2026-09-13 -- see workers/rpi_worker.sh's own header for the
# vulnerability this closes and tests/rpi_command_injection_test.sh for
# the attack-simulation regression tests).
shell_quote() {
  if [ -z "$1" ]; then
    printf "''"
    return 0
  fi
  printf '%s' "$1" | sed "s/'/'\\\\''/g; 1s/^/'/; \$s/\$/'/"
}

# validate_reason_strength REASON MIN_LEN MIN_DISTINCT -- the UTF-8-safe
# reason-strength check originally written for security/recover.sh's
# Phase 54 hardening (recovery-hardening item 1), factored out here so
# every reason-gated CLI shares the one tricky implementation instead of
# each re-deriving it. Prints exactly one of:
#   EMPTY                       -- reason is empty after trimming
#   TOO_SHORT<US><n>             -- trimmed length n < MIN_LEN
#   LOW_VARIETY<US><n>           -- n distinct characters < MIN_DISTINCT
#   OK<US><trimmed reason>       -- passes both checks
# where <US> is the ASCII unit separator (\x1f), chosen because a reason
# is free-form human text and must not be split on a byte a real reason
# could plausibly contain (unlike a tab or comma).
#
# Deliberately NOT bash's ${#var}/fold/sort/wc: under this repo's own
# launchd-invoked cron wrappers (LANG/LC_ALL unset), those tools silently
# fall back to byte-wise handling of multi-byte UTF-8, so a real Japanese
# sentence measured as ~3 "distinct characters" instead of the correct
# count (see ARCHITECTURE.md Phase 54 for the exact incident). python3's
# str type, fed stdin decoded explicitly as UTF-8, counts actual
# characters regardless of the calling process's locale.
#
# Deliberately NOT validated: whether the reason is actually true, or
# related to whatever incident it claims to resolve -- that remains an
# honor-system boundary (ARCHITECTURE.md Phase 31/32: no new
# authentication mechanism was authorized). This only raises the bar
# against a one-keystroke, contentless clear.
validate_reason_strength() {
  local reason="$1" min_len="$2" min_distinct="$3"
  printf '%s' "$reason" | python3 -c "
import sys
raw = sys.stdin.buffer.read().decode('utf-8', errors='replace')
trimmed = raw.strip()
min_len = int(sys.argv[1])
min_distinct = int(sys.argv[2])
sep = '\x1f'
if not trimmed:
    print('EMPTY')
elif len(trimmed) < min_len:
    print(f'TOO_SHORT{sep}{len(trimmed)}')
elif len(set(trimmed)) < min_distinct:
    print(f'LOW_VARIETY{sep}{len(set(trimmed))}')
else:
    print(f'OK{sep}{trimmed}')
" "$min_len" "$min_distinct"
}

# _reconcile_recovery_audit -- recovery-hardening item 3: detect (never
# gate on) a SHUTDOWN.lock that disappeared without a matching
# recovery_confirmed(_guardian) audit event -- i.e. cleared by something
# other than security/recover.sh (a direct `rm`, for instance). Purely
# advisory: logs a "shutdown_lock_bypass_suspected" audit event and a
# stderr warning, never blocks/denies/exits. Called only from the two
# real entry points (waio.sh, security/recover.sh), not from every
# individual worker script, to avoid redundant repeated checks within a
# single ORCHESTRATE pipeline run.
#
# trigger_shutdown() always logs "shutdown_triggered" (even on a
# redundant trip while already active -- see its own header), so any
# period where SHUTDOWN.lock existed has at least one such event on
# record. Reconciliation condition: the lock is currently absent, but
# the most recent shutdown_triggered event is not followed by a
# recovery_confirmed/recovery_confirmed_guardian event -- i.e. an
# incident that, per the audit trail, was never actually resolved via
# recover.sh, yet the lock is gone.
#
# Written defensively against `set -euo pipefail` inherited from every
# caller (waio.sh has -e; a failing `grep`/malformed-JSON `python3` call
# inside a pipeline under `pipefail` would otherwise abort the entire
# calling script) -- every risky pipeline ends in `|| true`, declared on
# its own line (never `local var=$(...)`, which bash-version-dependently
# masks/unmasks the substitution's own exit status), and this function
# always returns 0.
_reconcile_recovery_audit() {
  is_shutdown_active && return 0
  [ -f "$SECURITY_AUDIT_LOG" ] || return 0

  local last_trigger_json=""
  last_trigger_json="$(grep -F '"event_type": "shutdown_triggered"' "$SECURITY_AUDIT_LOG" 2>/dev/null | tail -1)" || true
  [ -n "$last_trigger_json" ] || return 0

  local last_trigger_ts="" last_trigger_run_id="unknown" last_trigger_worker="unknown" last_trigger_dest="unknown"
  last_trigger_ts="$(printf '%s' "$last_trigger_json" | python3 -c "
import json, sys
try:
    print(json.loads(sys.stdin.read()).get('timestamp',''))
except Exception:
    print('')" 2>/dev/null)" || true
  [ -n "$last_trigger_ts" ] || return 0
  last_trigger_run_id="$(printf '%s' "$last_trigger_json" | python3 -c "
import json, sys
try:
    print(json.loads(sys.stdin.read()).get('run_id','unknown'))
except Exception:
    print('unknown')" 2>/dev/null)" || true
  last_trigger_worker="$(printf '%s' "$last_trigger_json" | python3 -c "
import json, sys
try:
    print(json.loads(sys.stdin.read()).get('worker','unknown'))
except Exception:
    print('unknown')" 2>/dev/null)" || true
  last_trigger_dest="$(printf '%s' "$last_trigger_json" | python3 -c "
import json, sys
try:
    print(json.loads(sys.stdin.read()).get('destination','unknown'))
except Exception:
    print('unknown')" 2>/dev/null)" || true

  local last_recovery_ts=""
  last_recovery_ts="$(grep -E '"event_type": "recovery_confirmed(_guardian)?"' "$SECURITY_AUDIT_LOG" 2>/dev/null | tail -1 | python3 -c "
import json, sys
try:
    print(json.loads(sys.stdin.read()).get('timestamp',''))
except Exception:
    print('')" 2>/dev/null)" || true

  # A recovery at or after this trigger's own timestamp means it was
  # properly resolved via recover.sh -- nothing to flag. (Timestamps are
  # this codebase's one fixed %Y-%m-%dT%H:%M:%SZ format throughout, so
  # lexicographic string comparison is chronological comparison.)
  if [ -n "$last_recovery_ts" ] && [[ ! "$last_trigger_ts" > "$last_recovery_ts" ]]; then
    return 0
  fi

  local marker="${WAIO_RECOVER_RECONCILE_MARKER:-$SECURITY_LIB_DIR/state/.last_reconciled_trigger}"
  local already=""
  if [ -f "$marker" ]; then
    already="$(cat "$marker" 2>/dev/null)" || true
  fi
  [ "$already" = "$last_trigger_ts" ] && return 0

  local bypass_rc=0
  audit_log "shutdown_lock_bypass_suspected" "$last_trigger_run_id" "reconciliation" \
    "$last_trigger_worker" "$last_trigger_dest" "detected" \
    "SHUTDOWN.lock is absent but no recovery_confirmed(_guardian) event follows the shutdown_triggered event at $last_trigger_ts -- likely cleared without security/recover.sh" \
    || bypass_rc=$?   # never a bare non-zero here: waio.sh runs this under set -e
  echo "[WAIO] WARNING: possible unaudited recovery detected -- see $SECURITY_AUDIT_LOG (shutdown_lock_bypass_suspected)" >&2 || true
  # Mark this trigger as reconciled only once the detection is really
  # chained; a diverted/failed write is retried on the next reconciliation.
  if [ "$bypass_rc" -eq 0 ]; then
    printf '%s' "$last_trigger_ts" > "$marker" 2>/dev/null || true
  fi
  return 0
}
