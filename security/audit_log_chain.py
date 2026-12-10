#!/usr/bin/env python3
"""security/audit_log_chain.py -- the one implementation of the main audit
log's chain check, legacy-prefix binding and checkpoint I/O.

Used by security/lib.sh (audit_log, verify_audit_log_integrity) and by
security/audit_log_prefix_migrate.sh. Stdlib only. Never modifies the
audit log itself; the only file it writes is the checkpoint, and only
through write_checkpoint_atomic().

Checkpoint formats (told apart by field count, see ARCHITECTURE.md
"Audit log legacy prefix binding"):

  v1  <count>:<hash>                               prefix NOT bound
  v2  <count>:<hash>:<prefix_lines>:<prefix_sha256> prefix bound

  count          decimal, number of chained lines
  hash           64 lowercase hex, SHA-256 of the last chained line
  prefix_lines   decimal, number of b"\\n" bytes in the prefix range
  prefix_sha256  64 lowercase hex, SHA-256 of the prefix range's exact bytes

Anything else is "invalid". A v2 field is never written with a "v2:"
tag on purpose: code that predates v2 reads a tagged value as "no
checkpoint" (silent), but reads an untagged 4-field value as a hash
mismatch (loud).

Prefix range: the log is read as raw bytes and split on b"\\n" only.
The chain start line is the first non-empty line that parses as a JSON
object with a "prev_hash" key. The prefix range is byte 0 up to, not
including, the first byte of that line; with no chain start line it is
the whole file. An empty prefix is prefix_lines=0 and the SHA-256 of
zero bytes (EMPTY_SHA256) -- distinct from v1, which binds nothing.

Binding evidence (chained, so it is as tamper-evident as the chain):
the genesis line of a chain that started bound carries
"checkpoint_format": "v2"; security/audit_log_prefix_migrate.sh appends
an "audit_log_prefix_bound" event when it binds and an
"audit_log_prefix_unbound_downgrade" event when it legitimately
downgrades (both with stage "audit_log_prefix_migrate", written under
the audit lock in the same step as the checkpoint change). A v1
checkpoint whose latest chained evidence says "bound" is
prefix_downgraded: someone stripped the binding without the tool.
Lines in the unchained prefix never count as evidence.

Prefix baseline (v1 only, until a human migrates to v2): the first time
security/lib.sh's integrity handler sees a v1 log verify (ok or
ok:prefix_unbound), it appends an "audit_log_prefix_baseline" record --
prefix_lines and prefix_sha256 of the very bytes it verified -- to the
integrity alerts side channel (WAIO_AUDIT_INTEGRITY_ALERTS). From then
on a v1 log whose prefix differs from the LAST valid baseline record is
prefix_changed, which alerts like any other violation. This covers a v1
log with an empty prefix too: a forged line prepended to it no longer
passes as a one-time ok:prefix_unbound notice. Limits: the baseline is
trust-on-first-use, and it lives outside the chain -- deleting or
rewriting the alerts file resets it (a fresh one-time notice then shows
again). Only security/audit_log_prefix_migrate.sh --rebaseline replaces
a baseline on purpose. A v2 checkpoint binds the prefix itself and
ignores the baseline.

Subcommands (all print one line to stdout):
  verify LOG CHECKPOINT_FILE [ALERTS_FILE]
                               -> verification token (see verify()); with
                                  ALERTS_FILE, a v1 prefix is compared to
                                  its recorded baseline
  baseline ALERTS_FILE         -> "<prefix_lines> <prefix_sha256>" | none
  baseline-init ALERTS_FILE LOG CHECKPOINT_FILE
                               -> recorded <lines> | exists | skip:<why>
  baseline-append ALERTS_FILE PREFIX_LINES PREFIX_SHA256 REASON
                               -> recorded <lines> (rebaseline; no checks
                                  beyond field syntax -- the caller checks)
  format CHECKPOINT_FILE       -> none | v1 | v2 | invalid
  prefix LOG                   -> "<prefix_lines> <prefix_sha256> <chain_start_lineno|0>"
  bind CHECKPOINT_CONTENT LOG  -> v2 content for a v1 checkpoint (no write)
  write CHECKPOINT_FILE CONTENT-> atomically replaces the checkpoint
"""

import hashlib
import json
import os
import re
import sys
import tempfile
import time

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MIGRATE_STAGE = "audit_log_prefix_migrate"
BOUND_EVENT = "audit_log_prefix_bound"
DOWNGRADE_EVENT = "audit_log_prefix_unbound_downgrade"
BASELINE_EVENT = "audit_log_prefix_baseline"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_DEC = re.compile(r"(0|[1-9][0-9]*)")


def parse_checkpoint(content):
    """-> dict(format=v1|v2|invalid, count, hash, prefix_lines, prefix_sha256)."""
    fields = content.split(":")
    bad = {"format": "invalid"}
    if len(fields) not in (2, 4):
        return bad
    if not _DEC.fullmatch(fields[0]) or not _HEX64.fullmatch(fields[1]):
        return bad
    cp = {"format": "v1", "count": int(fields[0]), "hash": fields[1],
          "prefix_lines": None, "prefix_sha256": None}
    if len(fields) == 4:
        if not _DEC.fullmatch(fields[2]) or not _HEX64.fullmatch(fields[3]):
            return bad
        cp.update(format="v2", prefix_lines=int(fields[2]), prefix_sha256=fields[3])
    return cp


def read_checkpoint(path):
    try:
        with open(path, "r", encoding="ascii") as f:
            return f.read()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return ""  # present but unreadable/garbage -> parses as invalid


def scan(data):
    """Walk the log bytes. -> dict(broken=lineno|None, count, last_hash,
    prefix_end, prefix_lines, chain_start, bound)."""
    prev = "genesis"
    bound = False
    count = 0
    started = False
    prefix_end = None
    chain_start = 0
    pos = 0
    lineno = 0
    n = len(data)
    while pos < n:
        nl = data.find(b"\n", pos)
        end = n if nl == -1 else nl
        line = data[pos:end]
        lineno += 1
        start = pos
        pos = end + 1
        if not line:
            continue
        try:
            obj = json.loads(line.decode("utf-8"))
        except Exception:
            return {"broken": lineno}
        if not isinstance(obj, dict):
            return {"broken": lineno}
        if not started:
            if "prev_hash" not in obj:
                continue
            if obj["prev_hash"] != "genesis":
                return {"broken": lineno}
            started = True
            prefix_end = start
            chain_start = lineno
        if obj.get("prev_hash") != prev:
            return {"broken": lineno}
        if count == 0 and obj.get("checkpoint_format") == "v2":
            bound = True
        if obj.get("stage") == MIGRATE_STAGE:
            if obj.get("event_type") == BOUND_EVENT:
                bound = True
            elif obj.get("event_type") == DOWNGRADE_EVENT:
                bound = False
        count += 1
        prev = hashlib.sha256(line).hexdigest()
    if prefix_end is None:
        prefix_end = n
    return {"broken": None, "count": count, "last_hash": prev,
            "prefix_end": prefix_end,
            "prefix_lines": data.count(b"\n", 0, prefix_end),
            "prefix_sha256": hashlib.sha256(data[:prefix_end]).hexdigest(),
            "chain_start": chain_start, "bound": bound}


def read_baseline(alerts_path):
    """(prefix_lines, prefix_sha256) of the LAST well-formed baseline
    record in the alerts side channel, or None. Lines that are not JSON,
    not objects, of another event type or with malformed fields are
    skipped, so garbage appended after a valid record cannot erase it."""
    try:
        with open(alerts_path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    found = None
    for raw in data.split(b"\n"):
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict) or obj.get("event_type") != BASELINE_EVENT:
            continue
        lines, sha = obj.get("prefix_lines"), obj.get("prefix_sha256")
        if (isinstance(lines, int) and not isinstance(lines, bool) and lines >= 0
                and isinstance(sha, str) and _HEX64.fullmatch(sha)):
            found = (lines, sha)
    return found


def append_baseline(alerts_path, prefix_lines, prefix_sha256, source, reason=""):
    """One baseline record, appended with a single write."""
    if (not isinstance(prefix_lines, int) or prefix_lines < 0
            or not _HEX64.fullmatch(prefix_sha256 or "")):
        raise ValueError("malformed baseline")
    record = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "event_type": BASELINE_EVENT, "checkpoint_format": "v1",
              "prefix_lines": prefix_lines, "prefix_sha256": prefix_sha256,
              "source": source}
    if reason:
        record["reason"] = reason
    with open(alerts_path, "a") as f:
        f.write(json.dumps(record) + "\n")


def verify(log_path, checkpoint_content, baseline=None):
    with open(log_path, "rb") as f:
        data = f.read()
    return verify_data(data, checkpoint_content, baseline)


def verify_data(data, checkpoint_content, baseline=None):
    """Token, in precedence order:
    checkpoint_invalid > broken:N > prefix_mismatch > prefix_downgraded >
    truncated > checkpoint_mismatch > prefix_changed > ok:prefix_unbound > ok.
    baseline: (prefix_lines, prefix_sha256) from read_baseline(), or None;
    used for v1 checkpoints only."""
    cp = parse_checkpoint(checkpoint_content)
    if cp["format"] == "invalid":
        return "checkpoint_invalid"
    s = scan(data)
    if s["broken"] is not None:
        return "broken:%d" % s["broken"]
    if cp["format"] == "v2" and (s["prefix_lines"] != cp["prefix_lines"]
                                 or s["prefix_sha256"] != cp["prefix_sha256"]):
        return "prefix_mismatch"
    if cp["format"] == "v1" and s["bound"]:
        return "prefix_downgraded"
    if s["count"] < cp["count"]:
        return "truncated"
    if s["count"] != cp["count"] or s["last_hash"] != cp["hash"]:
        return "checkpoint_mismatch"
    if (cp["format"] == "v1" and baseline is not None
            and (s["prefix_lines"], s["prefix_sha256"]) != tuple(baseline)):
        return "prefix_changed"
    if cp["format"] == "v1" and s["prefix_end"] > 0:
        return "ok:prefix_unbound"
    return "ok"


def bind(checkpoint_content, log_path):
    """v2 content for a v1 checkpoint whose log verifies. Raises ValueError."""
    cp = parse_checkpoint(checkpoint_content)
    if cp["format"] != "v1":
        raise ValueError("checkpoint is %s, not v1" % cp["format"])
    result = verify(log_path, checkpoint_content)
    if result not in ("ok", "ok:prefix_unbound"):
        raise ValueError("log does not verify: %s" % result)
    with open(log_path, "rb") as f:
        s = scan(f.read())
    return "%d:%s:%d:%s" % (cp["count"], cp["hash"], s["prefix_lines"], s["prefix_sha256"])


def write_checkpoint_atomic(path, content):
    """Temp file in the same directory, fsync, rename over, fsync the
    directory. Readers see the old content or the new, never a partial
    file. On any failure the old checkpoint is left untouched."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".%s.tmp." % os.path.basename(path), dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass  # directory fsync is best-effort (not supported everywhere)


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "verify" and len(argv) in (4, 5):
            content = read_checkpoint(argv[3])
            baseline = read_baseline(argv[4]) if len(argv) == 5 else None
            print(verify(argv[2], "" if content is None else content, baseline))
        elif cmd == "baseline" and len(argv) == 3:
            b = read_baseline(argv[2])
            print("none" if b is None else "%d %s" % b)
        elif cmd == "baseline-init" and len(argv) == 5:
            # Records the first baseline from the SAME bytes it verifies, so
            # a prefix changed between a verify and this call cannot become
            # the baseline unnoticed.
            content = read_checkpoint(argv[4])
            fmt = "none" if content is None else parse_checkpoint(content)["format"]
            if fmt != "v1":
                print("skip:%s" % fmt)
            elif read_baseline(argv[2]) is not None:
                print("exists")
            else:
                with open(argv[3], "rb") as f:
                    data = f.read()
                result = verify_data(data, content)
                if result not in ("ok", "ok:prefix_unbound"):
                    print("skip:%s" % result)
                else:
                    s = scan(data)
                    append_baseline(argv[2], s["prefix_lines"], s["prefix_sha256"], "first_seen")
                    print("recorded %d" % s["prefix_lines"])
        elif cmd == "baseline-append" and len(argv) == 6:
            if not _DEC.fullmatch(argv[3]):
                raise ValueError("malformed prefix_lines")
            append_baseline(argv[2], int(argv[3]), argv[4], "rebaseline", argv[5])
            print("recorded %s" % argv[3])
        elif cmd == "format" and len(argv) == 3:
            content = read_checkpoint(argv[2])
            print("none" if content is None else parse_checkpoint(content)["format"])
        elif cmd == "prefix" and len(argv) == 3:
            with open(argv[2], "rb") as f:
                s = scan(f.read())
            if s["broken"] is not None:
                print("broken:%d" % s["broken"])
                return 1
            print("%d %s %d" % (s["prefix_lines"], s["prefix_sha256"], s["chain_start"]))
        elif cmd == "bind" and len(argv) == 4:
            print(bind(argv[2], argv[3]))
        elif cmd == "write" and len(argv) == 4:
            if parse_checkpoint(argv[3])["format"] == "invalid":
                print("refusing to write an invalid checkpoint", file=sys.stderr)
                return 2
            write_checkpoint_atomic(argv[2], argv[3])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
