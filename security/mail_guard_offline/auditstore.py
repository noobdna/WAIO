"""security/mail_guard_offline/auditstore.py -- report store chained through
the BOZE audit log (integration decision D-3).

The tamper evidence is boze/audit/auditlog.py, the same append-only,
hash-chained, checkpointed log BOZE uses. That log only stores a SHA-256 of
each payload and at most 4 KiB of detail, so the full (redacted) reports
live in a sidecar file and the chain carries their hashes.

Files for --audit-log LOG (all mode 0600, all next to LOG):
  LOG                      BOZE chain: one record per scanned message,
                           actor=mail_guard_offline action=scan,
                           payload_sha256 = sha256(report line),
                           detail = schema + verdict summary
  LOG.checkpoint, LOG.lock BOZE's own checkpoint and lock
  LOG.reports.jsonl        the report lines, in chain order
  LOG.reports.checkpoint   {"seq", "size"} of the reports file
  LOG.store.lock           held across "write report + chain it", so the two
                           files can never interleave between writers

Properties (each has a test in tests/mail_guard_offline/test_auditstore.py):
  * any number of concurrent writers: the chain stays intact, no gaps;
  * append cost does not grow with the log (no full re-read per append);
  * truncation, edits, deletions and unchained report lines are detected;
  * fail closed: if the reports file no longer matches its checkpoint, the
    append is refused, except for the one benign crash window (report and
    chain record both written, checkpoint not yet updated), which is
    recognised exactly and rolled forward.

Logs written by v0.1 (mail_guard_monitor's own JSONL chain) are read by
mgm_lib.LegacyAuditLog through `mgo.py verify|list|report --legacy`; they are
never rewritten or converted.
"""

import fcntl
import hashlib
import json
import os
import sys

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO not in sys.path:
    # Appended, never inserted: nothing in the repo root may shadow an
    # installed module. The identity check below makes sure the BOZE log we
    # got is this repository's and not some installed "boze".
    sys.path.append(_REPO)
from boze.audit import auditlog as _boze  # noqa: E402

if not os.path.abspath(_boze.__file__).startswith(os.path.join(_REPO, "boze") + os.sep):
    raise ImportError("boze.audit.auditlog resolved outside this repository: %s" % _boze.__file__)

from .mgm_lib import scrub_secrets  # noqa: E402

SCHEMA = "mgo.v1"
ACTOR = "mail_guard_offline"
ACTION = "scan"


class StoreError(Exception):
    """The store cannot be appended to safely (or read consistently)."""


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _paths(log):
    return {"reports": log + ".reports.jsonl", "rcp": log + ".reports.checkpoint",
            "lock": log + ".store.lock"}


def _read_rcp(path):
    try:
        with open(path, encoding="utf-8") as fh:
            cp = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise StoreError("reports checkpoint unreadable: %s" % e)
    if not isinstance(cp, dict) or not isinstance(cp.get("seq"), int) or not isinstance(cp.get("size"), int):
        raise StoreError("reports checkpoint malformed")
    return cp


def _write_rcp(path, seq, size):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps({"seq": seq, "size": size}, sort_keys=True).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _size(path):
    try:
        return os.path.getsize(path)
    except FileNotFoundError:
        return 0


def _last_chain_record(log):
    """Last BOZE record (dict) or None. Reads the file; used only on the
    crash-recovery path, never on a normal append."""
    last = None
    try:
        with open(log, "rb") as fh:
            for raw in fh:
                if raw.endswith(b"\n"):
                    last = raw[:-1]
    except FileNotFoundError:
        return None
    return json.loads(last.decode("utf-8")) if last else None


def _recover_or_refuse(log, p, cp):
    """Called under the store lock when the reports file and its checkpoint
    disagree. Rolls forward only the exact benign crash state; else raises."""
    size = _size(p["reports"])
    if size < cp["size"]:
        raise StoreError("reports file is shorter than its checkpoint (truncated?)")
    with open(p["reports"], "rb") as fh:
        fh.seek(cp["size"])
        extra = fh.read()
    if extra.count(b"\n") != 1 or not extra.endswith(b"\n"):
        raise StoreError("unexpected data after the reports checkpoint; run verify")
    line = extra[:-1]
    rec = _last_chain_record(log)
    if rec is not None and rec.get("seq") == cp["seq"] + 1 and rec.get("payload_sha256") == _sha(line):
        _write_rcp(p["rcp"], rec["seq"], size)          # crash after chaining: roll forward
        return rec["seq"], size
    raise StoreError("a report line is not chained (crash before chaining, or an edit); "
                     "run verify, keep the files as evidence, start a new log")


def append(log, report):
    """Store one report and chain it. Returns {"seq", "line_sha256"}.
    Secret-looking substrings are scrubbed here, so no caller can skip it."""
    report = scrub_secrets(report)
    line = json.dumps(report, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    detail = {"schema": SCHEMA, "verdict": report.get("verdict"), "severity": report.get("severity"),
              "score": report.get("score"), "findings": len(report.get("findings") or [])}
    p = _paths(log)
    lfd = os.open(p["lock"], os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        cp = _read_rcp(p["rcp"])
        if cp is None:
            if _size(p["reports"]) or _size(log):
                raise StoreError("reports checkpoint missing for a non-empty store")
            cp = {"seq": 0, "size": 0}
        if _size(p["reports"]) != cp["size"]:
            cp["seq"], cp["size"] = _recover_or_refuse(log, p, cp)
        fd = os.open(p["reports"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            data = line + b"\n"
            if os.write(fd, data) != len(data):
                raise StoreError("short write to the reports file")
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            rec = _boze.append(log, ACTOR, ACTION, payload=line, detail=detail)
        except _boze.AuditError as e:
            raise StoreError("chain append refused: %s" % e)
        if rec["seq"] != cp["seq"] + 1:
            raise StoreError("chain seq %d does not follow reports seq %d (something else wrote "
                             "to the chain); run verify" % (rec["seq"], cp["seq"]))
        _write_rcp(p["rcp"], rec["seq"], cp["size"] + len(data))
        return {"seq": rec["seq"], "line_sha256": rec["line_sha256"]}
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)


def read(log):
    """Return (records, errors). records = [{"seq", "ts", "report"}] for every
    chain record whose report line is present and matches; errors lists every
    inconsistency. An empty error list means the store verified."""
    errors = []
    v = _boze.verify(log)
    errors += ["chain: " + e for e in v["errors"]]
    p = _paths(log)
    records = []
    try:
        cp = _read_rcp(p["rcp"])
    except StoreError as e:
        cp, errors = None, errors + [str(e)]
    try:
        rf = open(p["reports"], "rb")
    except FileNotFoundError:
        rf = None
    try:
        cf = open(log, "rb")
    except FileNotFoundError:
        cf = None
    try:
        size = 0
        for raw in (cf or []):
            if not raw.endswith(b"\n"):
                break                                    # already reported by boze verify
            try:
                rec = json.loads(raw[:-1].decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                break
            rline = rf.readline() if rf else b""
            if not rline.endswith(b"\n"):
                errors.append("seq %s: report line missing" % rec.get("seq"))
                break
            size += len(rline)
            if rec.get("actor") != ACTOR or rec.get("action") != ACTION:
                errors.append("seq %s: not a %s record" % (rec.get("seq"), ACTOR))
            if _sha(rline[:-1]) != rec.get("payload_sha256"):
                errors.append("seq %s: report line does not match its chained hash" % rec.get("seq"))
                continue
            records.append({"seq": rec.get("seq"), "ts": rec.get("ts"),
                            "report": json.loads(rline[:-1].decode("utf-8"))})
        if rf is not None and rf.read(1):
            errors.append("report lines after the last chained record (unchained data)")
    finally:
        if rf:
            rf.close()
        if cf:
            cf.close()
    if cp is None:
        if v["last_seq"] or _size(p["reports"]):
            errors.append("reports checkpoint missing")
    elif not errors and (cp["seq"] != v["last_seq"] or cp["size"] != _size(p["reports"])):
        errors.append("reports file does not match its checkpoint")
    return records, errors


def verify(log):
    """(ok, errors)."""
    _, errors = read(log)
    return not errors, errors
