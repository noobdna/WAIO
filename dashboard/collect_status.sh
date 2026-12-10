#!/bin/bash
set -uo pipefail

# dashboard/collect_status.sh -- read-only data collector for the WAIO
# Dashboard (dashboard/index.html). Data layer only: this script never
# writes to security/state/SHUTDOWN.lock, never calls
# security/recover.sh, never modifies security/lib.sh,
# notify_shutdown.sh, any Guardian file, authorized_keys, or
# sshd_config.d. It only reads already-existing local files and
# (optionally, with --run-tests) runs the three existing regression
# suites as unmodified external processes, parsing their own stdout
# summary line -- it never edits those test files.
#
# No SSH, no network call of any kind: "Guardian configured" below
# means "the forced-command line is present in this machine's own
# ~/.ssh/authorized_keys", checked by a local file read, never by
# connecting to 800号機.
#
# Also reads (never writes) the DuCoPA Guardian Control Plane's own
# state (security/guardian.sh, Phase 57-60: GUARDIAN_STATE,
# GUARDIAN_QUARANTINE, GUARDIAN_CRITICAL_EVENTS) via guardian_get_state
# and direct reads of the plain-text files security/lib.sh already
# exposes as variables -- never guardian_set_state/
# guardian_quarantine_agent/guardian_release_agent/guardian_approve.
#
# Usage:
#   ./dashboard/collect_status.sh              # fast, read-only snapshot
#   ./dashboard/collect_status.sh --run-tests   # also runs the three
#                                                # existing suites and
#                                                # records PASS/FAIL/SKIP
#                                                # counts (slower; L1/L2/
#                                                # N1-N4 will attempt real
#                                                # LAN traffic if reachable)
#
# Output: logs/waio-status-latest.json (logs/ already gitignored).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"
source security/lib.sh

RUN_TESTS="false"
[ "${1:-}" = "--run-tests" ] && RUN_TESTS="true"

now_iso() { python3 -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"))'; }
now_epoch() { python3 -c 'import time; print(f"{time.time():.6f}")'; }

GENERATED_AT="$(now_iso)"

# --- Shutdown / Containment state -------------------------------------
SHUTDOWN_ACTIVE="false"
SHUTDOWN_REASON=""
SHUTDOWN_TRIGGERED_AT=""
SHUTDOWN_AGE_SECONDS="0"
if is_shutdown_active; then
  SHUTDOWN_ACTIVE="true"
  SHUTDOWN_REASON="$(sed -n 's/^reason: //p' "$SHUTDOWN_LOCK" | head -1)"
  SHUTDOWN_TRIGGERED_AT="$(sed -n 's/^triggered_at: //p' "$SHUTDOWN_LOCK" | head -1)"
  if [ -n "$SHUTDOWN_TRIGGERED_AT" ]; then
    SHUTDOWN_AGE_SECONDS="$(python3 -c "
import datetime
try:
    t = datetime.datetime.strptime('$SHUTDOWN_TRIGGERED_AT', '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
    print(f'{(datetime.datetime.now(datetime.timezone.utc) - t).total_seconds():.1f}')
except Exception:
    print('0')
")"
  fi
fi

# --- Most recent recovery event (for the RECOVERY status window) ------
RECENT_RECOVERY="false"
LAST_RECOVERY_AT=""
if [ -f "$SECURITY_AUDIT_LOG" ]; then
  LAST_RECOVERY_LINE="$(grep -E '"event_type": "recovery_confirmed(_guardian)?"' "$SECURITY_AUDIT_LOG" 2>/dev/null | tail -1)"
  if [ -n "$LAST_RECOVERY_LINE" ]; then
    LAST_RECOVERY_AT="$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['timestamp'])" "$LAST_RECOVERY_LINE" 2>/dev/null || true)"
    if [ -n "$LAST_RECOVERY_AT" ]; then
      RECOVERY_AGE_SECONDS="$(python3 -c "
import datetime
try:
    t = datetime.datetime.strptime('$LAST_RECOVERY_AT', '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
    print(f'{(datetime.datetime.now(datetime.timezone.utc) - t).total_seconds():.1f}')
except Exception:
    print('999999')
")"
      # "recent" = within the last 5 minutes (300s), an arbitrary but
      # documented window, not a precise/verified decay model.
      if python3 -c "exit(0 if $RECOVERY_AGE_SECONDS <= 300 else 1)" 2>/dev/null; then
        RECENT_RECOVERY="true"
      fi
    fi
  fi
fi

# --- WAIO-wide status (NORMAL / ALERT / CONTAINMENT / RECOVERY) -------
# Approximation, documented honestly: Detection->Containment is
# structurally near-instant by design (independently measured at
# well under 1s in Red Team Phase 2 / the 60 SEC RESPONSE TEST), so
# there is no reliable static signal to distinguish "just detected,
# not yet contained" from "contained and holding" other than elapsed
# time since the lock was written. ALERT = within the 60s response
# SLA window; CONTAINMENT = still locked down after it. This is an
# elapsed-time heuristic, not a independently-verified state machine.
if [ "$SHUTDOWN_ACTIVE" = "true" ]; then
  if python3 -c "exit(0 if $SHUTDOWN_AGE_SECONDS <= 60 else 1)" 2>/dev/null; then
    WAIO_STATUS="ALERT"
  else
    WAIO_STATUS="CONTAINMENT"
  fi
elif [ "$RECENT_RECOVERY" = "true" ]; then
  WAIO_STATUS="RECOVERY"
else
  WAIO_STATUS="NORMAL"
fi

# --- Guardian configuration presence (local file read, no SSH) --------
GUARDIAN_CONFIGURED="false"
if [ -f "$HOME/.ssh/authorized_keys" ] && grep -q "guardian_recover_wrapper.sh" "$HOME/.ssh/authorized_keys" 2>/dev/null; then
  GUARDIAN_CONFIGURED="true"
fi
LAST_GUARDIAN_RECOVERY_AT=""
if [ -f "$SECURITY_AUDIT_LOG" ]; then
  LAST_GUARDIAN_LINE="$(grep '"event_type": "recovery_confirmed_guardian"' "$SECURITY_AUDIT_LOG" 2>/dev/null | tail -1)"
  if [ -n "$LAST_GUARDIAN_LINE" ]; then
    LAST_GUARDIAN_RECOVERY_AT="$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['timestamp'])" "$LAST_GUARDIAN_LINE" 2>/dev/null || true)"
  fi
fi

# --- DuCoPA Guardian Control Plane state (security/guardian.sh) -------
# Distinct from the "guardian" key above, which reflects the OLDER
# SSH-based Guardian Recovery Protocol's local configuration presence
# (Phase 33-38, authorized_keys entry only). This is the state machine
# Phase 57-60 built (NORMAL/WARNING/BLOCKED/HUMAN_APPROVAL_REQUIRED/
# SHUTDOWN), its quarantine list, and the auto-quarantine critical-event
# counters -- entirely unrepresented on the Dashboard until now.
# Read-only: this collector never calls guardian_set_state/
# guardian_quarantine_agent/guardian_release_agent/guardian_approve --
# only the existing guardian_get_state accessor and direct reads of the
# two plain-text files security/guardian.sh already exposes as variables
# after `source security/lib.sh` (same pattern this script already uses
# for $SHUTDOWN_LOCK above).
GUARDIAN_CP_STATE="$(guardian_get_state 2>/dev/null || echo "NORMAL")"

GUARDIAN_CP_QUARANTINED_JSON="[]"
if [ -f "$GUARDIAN_QUARANTINE_FILE" ]; then
  GUARDIAN_CP_QUARANTINED_JSON="$(python3 -c '
import json, sys
agents = [l.strip() for l in sys.stdin if l.strip()]
print(json.dumps(agents))
' < "$GUARDIAN_QUARANTINE_FILE")"
fi

GUARDIAN_CP_CRITICAL_COUNTS_JSON="{}"
if [ -f "$GUARDIAN_CRITICAL_EVENTS_FILE" ]; then
  GUARDIAN_CP_CRITICAL_COUNTS_JSON="$(python3 -c '
import json, sys
counts = {}
for line in sys.stdin:
    line = line.strip()
    if not line or "|" not in line:
        continue
    agent, _, count = line.partition("|")
    try:
        counts[agent] = int(count)
    except ValueError:
        continue
print(json.dumps(counts))
' < "$GUARDIAN_CRITICAL_EVENTS_FILE")"
fi

# --- notify_shutdown.sh auto-notify configuration (local read only) ---
NOTIFY_AUTO_ENABLED="false"
if [ "${WAIO_AUTO_NOTIFY:-}" = "1" ]; then
  NOTIFY_AUTO_ENABLED="true"
elif [ -f "$HOME/.waio.env" ] && grep -qE '^\s*export\s+WAIO_AUTO_NOTIFY=1' "$HOME/.waio.env" 2>/dev/null; then
  NOTIFY_AUTO_ENABLED="true"
fi

# --- Recent audit log events (last 10, most recent first) -------------
RECENT_EVENTS_JSON="[]"
if [ -f "$SECURITY_AUDIT_LOG" ]; then
  RECENT_EVENTS_JSON="$(tail -10 "$SECURITY_AUDIT_LOG" | python3 -c '
import json, sys
lines = [l for l in sys.stdin if l.strip()]
events = []
for l in reversed(lines):
    try:
        events.append(json.loads(l))
    except Exception:
        pass
print(json.dumps(events))
')"
fi

# --- Optional: run the three existing, unmodified regression suites ---
TEST_RESULTS_JSON="null"
if [ "$RUN_TESTS" = "true" ]; then
  parse_summary() {
    # Parses "=== Summary: N passed, M failed[, K skipped] ===" from
    # the suite's own unmodified stdout. Does not alter the suite.
    local output="$1"
    echo "$output" | grep -oE '=== Summary: [0-9]+ passed, [0-9]+ failed(, [0-9]+ skipped)? ===' | tail -1
  }
  # tests/security_test.sh (Phase 84) now refuses to run at all unless
  # WAIO_SHUTDOWN_LOCK/WAIO_AUDIT_LOG are set explicitly -- pointed at a
  # throwaway scratch dir here so --run-tests keeps reporting a real
  # pass/fail count without ever touching this deployment's real
  # security/state/SHUTDOWN.lock or logs/security-audit.jsonl.
  SEC_ISOLATION_DIR="$(mktemp -d)"
  SEC_OUT="$(WAIO_SHUTDOWN_LOCK="$SEC_ISOLATION_DIR/SHUTDOWN.lock" WAIO_AUDIT_LOG="$SEC_ISOLATION_DIR/security-audit.jsonl" ./tests/security_test.sh 2>&1)"; SEC_RC=$?
  rm -rf "$SEC_ISOLATION_DIR"
  SEC_SUMMARY="$(parse_summary "$SEC_OUT")"
  WAIO_OUT="$(./tests/waio_test.sh 2>&1)"; WAIO_RC=$?
  WAIO_SUMMARY="$(parse_summary "$WAIO_OUT")"
  ORCH_OUT="$(./tests/orchestrate_worker_test.sh 2>&1)"; ORCH_RC=$?
  ORCH_SUMMARY="$(parse_summary "$ORCH_OUT")"

  TEST_RESULTS_JSON="$(python3 -c '
import json, re, sys

def parse(summary, rc):
    m = re.search(r"(\d+) passed, (\d+) failed(?:, (\d+) skipped)?", summary or "")
    if not m:
        return {"passed": None, "failed": None, "skipped": None, "exit_code": rc, "raw": summary}
    return {
        "passed": int(m.group(1)),
        "failed": int(m.group(2)),
        "skipped": int(m.group(3)) if m.group(3) else 0,
        "exit_code": rc,
        "raw": summary,
    }

sec_summary, sec_rc, waio_summary, waio_rc, orch_summary, orch_rc = sys.argv[1:7]
print(json.dumps({
    "collected_at": sys.argv[7],
    "security": parse(sec_summary, int(sec_rc)),
    "waio": parse(waio_summary, int(waio_rc)),
    "orchestrate": parse(orch_summary, int(orch_rc)),
}))
' "$SEC_SUMMARY" "$SEC_RC" "$WAIO_SUMMARY" "$WAIO_RC" "$ORCH_SUMMARY" "$ORCH_RC" "$(now_iso)")"

  # Leave WAIO's own state exactly as the suites left it -- they already
  # clean up after themselves (recover.sh --confirm on every trip); no
  # extra cleanup performed here.
fi

# --- Assemble and write --------------------------------------------------
mkdir -p logs
RESPONSE60_PATH="logs/response60-latest.json"
RESPONSE60_JSON="null"
if [ -f "$RESPONSE60_PATH" ]; then
  RESPONSE60_JSON="$(cat "$RESPONSE60_PATH")"
fi

# --- Audit log integrity (read-only: verify + checkpoint format) -------
# ok:prefix_unbound is reported as DEGRADED with migration_pending, never
# folded into a plain "verified": the chain checks out but a legacy prefix
# is not protected until security/audit_log_prefix_migrate.sh binds it.
AUDIT_INTEGRITY_RESULT="$(verify_audit_log_integrity 2>/dev/null)" || AUDIT_INTEGRITY_RESULT="check_failed"
[ -n "$AUDIT_INTEGRITY_RESULT" ] || AUDIT_INTEGRITY_RESULT="check_failed"
AUDIT_CHECKPOINT_FORMAT="$(python3 security/audit_log_chain.py format "$AUDIT_LOG_CHECKPOINT" 2>/dev/null)" || AUDIT_CHECKPOINT_FORMAT="unknown"
[ -n "$AUDIT_CHECKPOINT_FORMAT" ] || AUDIT_CHECKPOINT_FORMAT="unknown"

# --- System identity (WAIO = BLUE / GUARDIAN, Governance & Security
# Control Plane). Additive "identity" key; read-only. Version: WAIO_VERSION
# if set, else `git describe` of this checkout, else "unknown". Node:
# WAIO_NODE_ID if set, else `hostname -s`. Both are sanitised in Python below
# (the dashboard renders them with textContent, but never trust them anyway).
WAIO_IDENTITY_VERSION="${WAIO_VERSION:-$(git -C "$SCRIPT_DIR" describe --tags --always --dirty 2>/dev/null || echo unknown)}"
WAIO_IDENTITY_NODE="${WAIO_NODE_ID:-$(hostname -s 2>/dev/null || echo unknown)}"

python3 -c '
import json, re, sys

def _clean(v):
    v = (v or "").strip()
    return v if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}", v) else "unknown"

(generated_at, waio_status, shutdown_active, shutdown_reason, shutdown_triggered_at,
 shutdown_age, guardian_configured, last_guardian_recovery_at, notify_enabled,
 recent_events_json, test_results_json, response60_json,
 guardian_cp_state, guardian_cp_quarantined_json, guardian_cp_critical_counts_json,
 identity_version, identity_node, audit_integrity_result, audit_checkpoint_format) = sys.argv[1:20]

def _audit_integrity(result, fmt):
    if result == "ok":
        status = "verified"
    elif result == "ok:prefix_unbound":
        status = "degraded"
    elif result == "ok:no_checkpoint":
        status = "unverified"
    else:
        status = "alert"
    return {
        "result": result,
        "status": status,
        "checkpoint_format": fmt,
        "prefix_bound": fmt == "v2",
        "migration_pending": fmt == "v1",
        "note": "verify_audit_log_integrity() at collection time. degraded = the chain verifies but the legacy prefix is not bound (v1 checkpoint); migration_pending = v1 checkpoint, run security/audit_log_prefix_migrate.sh --check and have a human review the prefix.",
    }

data = {
    "generated_at": generated_at,
    "identity": {
        "product": "WAIO",
        "full_name": "World AI Orchestrator",
        "role": "Governance & Security Control Plane",
        "plane": "governance",
        "theme": "blue",
        "version": _clean(identity_version),
        "node": _clean(identity_node),
        "counterpart": {"product": "TAKOMACHI", "role": "AI Orchestration & Execution Plane"},
        "note": "Static self-description written by collect_status.sh. version = WAIO_VERSION or git describe of this checkout; node = WAIO_NODE_ID or hostname -s.",
    },
    "waio_status": waio_status,
    "waio_status_note": "Elapsed-time heuristic (ALERT <=60s since trigger, else CONTAINMENT; RECOVERY <=300s since last recovery event, else NORMAL) -- not an independently verified state machine, see ARCHITECTURE.md.",
    "shutdown": {
        "active": shutdown_active == "true",
        "reason": shutdown_reason or None,
        "triggered_at": shutdown_triggered_at or None,
        "age_seconds": float(shutdown_age) if shutdown_active == "true" else None,
    },
    "guardian": {
        "authorized_keys_entry_present": guardian_configured == "true",
        "last_guardian_recovery_at": last_guardian_recovery_at or None,
        "note": "Local file read only (this machines own ~/.ssh/authorized_keys) -- no SSH to 800号機 performed by this collector.",
    },
    "guardian_control_plane": {
        "state": guardian_cp_state,
        "is_blocking": guardian_cp_state in ("BLOCKED", "HUMAN_APPROVAL_REQUIRED", "SHUTDOWN"),
        "quarantined_agents": json.loads(guardian_cp_quarantined_json),
        "critical_event_counts": json.loads(guardian_cp_critical_counts_json),
        "note": "DuCoPA (Dual Control Plane Architecture) Guardian Control Plane state (security/guardian.sh, Phase 57-60) -- distinct from the guardian key above, which reflects only the older SSH-based Guardian Recovery Protocol local configuration presence (Phase 33-38). critical_event_counts are the opt-in automatic-quarantine policy per-agent counters (Phase 60); empty unless WAIO_GUARDIAN_AUTO_QUARANTINE=1 has been used.",
    },
    "notify": {
        "auto_notify_enabled": notify_enabled == "true",
        "note": "Reflects WAIO_AUTO_NOTIFY in this shells environment or ~/.waio.env at collection time; does not confirm a notification was ever actually delivered.",
    },
    "recent_events": json.loads(recent_events_json),
    "test_results": json.loads(test_results_json),
    "response60_latest": json.loads(response60_json),
    "audit_log_integrity": _audit_integrity(audit_integrity_result, audit_checkpoint_format),
}
with open("logs/waio-status-latest.json", "w") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")
' "$GENERATED_AT" "$WAIO_STATUS" "$SHUTDOWN_ACTIVE" "$SHUTDOWN_REASON" "$SHUTDOWN_TRIGGERED_AT" \
  "$SHUTDOWN_AGE_SECONDS" "$GUARDIAN_CONFIGURED" "$LAST_GUARDIAN_RECOVERY_AT" "$NOTIFY_AUTO_ENABLED" \
  "$RECENT_EVENTS_JSON" "$TEST_RESULTS_JSON" "$RESPONSE60_JSON" \
  "$GUARDIAN_CP_STATE" "$GUARDIAN_CP_QUARANTINED_JSON" "$GUARDIAN_CP_CRITICAL_COUNTS_JSON" \
  "$WAIO_IDENTITY_VERSION" "$WAIO_IDENTITY_NODE" \
  "$AUDIT_INTEGRITY_RESULT" "$AUDIT_CHECKPOINT_FORMAT"

echo "[COLLECT STATUS] WAIO status: $WAIO_STATUS"
echo "[COLLECT STATUS] Written to logs/waio-status-latest.json"
