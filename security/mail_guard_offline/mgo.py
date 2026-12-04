#!/usr/bin/env python3
"""MAIL GUARD offline analyzer CLI (WAIO-MG-001). MONITOR ONLY.

  mgo.py scan   <file.eml|file.emlx|dir> --audit-log LOG [--config CFG] [--no-redact]
  mgo.py list   --audit-log LOG [--legacy]
  mgo.py report --audit-log LOG [--out report.md] [--legacy]
  mgo.py verify --audit-log LOG [--legacy]
  mgo.py scan ... --intel [--dns-snapshot SNAP.json]   (local SPF/DKIM/DMARC)
  mgo.py dns-check --snapshot SNAP --domain D [--selectors a,b] [--policy-file P]
  mgo.py dns-diff BASE.json NEW.json
  mgo.py dns-collect --domain D --out SNAP.json   (OPERATOR ONLY: live dig queries)

The audit log is the BOZE hash chain (boze/audit/auditlog.py) plus a
reports sidecar; see auditstore.py. --legacy reads a v0.1
(mail_guard_monitor) log read-only; nothing ever writes that format.

Reads input read-only; writes only the audit log / report paths given.
Never deletes, moves, quarantines or forwards mail; no network access.
Exit codes: 0 ok, 1 usage/input error, 2 audit chain broken,
            3 refused (unsafe output path), 4 dns-check/diff found high/critical.
"""

import argparse
import json
import os
import sys

# Import this directory as the package "mail_guard_offline". The security/
# directory is APPENDED to sys.path, so no name in it can shadow an installed
# module; the identity check refuses a same-named package from elsewhere.
_HERE = os.path.dirname(os.path.abspath(__file__))
_SECURITY = os.path.dirname(_HERE)
if _SECURITY not in sys.path:
    sys.path.append(_SECURITY)
import mail_guard_offline  # noqa: E402

if os.path.dirname(os.path.abspath(mail_guard_offline.__file__)) != _HERE:
    sys.exit("refused: mail_guard_offline resolved to %s, not %s" % (mail_guard_offline.__file__, _HERE))
from mail_guard_offline import mgm_lib  # noqa: E402

INPUT_SUFFIXES = (".eml", ".emlx")


def _iter_inputs(target):
    if os.path.isdir(target):
        for root, dirs, files in os.walk(target):
            dirs.sort()
            for n in sorted(files):
                if n.lower().endswith(INPUT_SUFFIXES):
                    yield os.path.join(root, n)
    else:
        yield target


def _inside(child, parent):
    c, p = os.path.realpath(child), os.path.realpath(parent)
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


def cmd_scan(a):
    cfg = {}
    if a.config:
        with open(a.config, encoding="utf-8") as fh:
            cfg = json.load(fh)
        unknown = set(cfg) - set(mgm_lib.DEFAULT_CONFIG) - {"_comment", "smime_ca_file"}
        if unknown:
            print("config: unknown keys %s" % sorted(unknown), file=sys.stderr)
            return 1
        cfg.pop("_comment", None)
    if not os.path.exists(a.target):
        print("input not found: %s" % a.target, file=sys.stderr)
        return 1
    indir = a.target if os.path.isdir(a.target) else os.path.dirname(a.target) or "."
    if _inside(a.audit_log, indir):
        print("refused: audit log must not be written inside the input "
              "directory (inputs are read-only)", file=sys.stderr)
        return 3
    from mail_guard_offline import auditstore
    resolver = None
    if a.dns_snapshot:
        from mail_guard_offline import dnsdata
        resolver = dnsdata.StaticResolver.from_file(a.dns_snapshot)
    n = 0
    for path in _iter_inputs(a.target):
        try:
            if a.intel or resolver is not None:
                from mail_guard_offline import intel
                with open(path, "rb") as fh:
                    raw = mgm_lib.strip_emlx(fh.read(mgm_lib.MAX_EML_BYTES + 1))
                rep = intel.analyze(raw, cfg, resolver, source_name=os.path.basename(path))
            else:
                rep = mgm_lib.analyze_file(path, cfg)
        except Exception as e:  # keep going; record the failure
            rep = mgm_lib._finish(
                {"tool": "mail_guard_offline", "version": mgm_lib.VERSION,
                 "mode": "MONITOR_ONLY", "action_taken": "none",
                 "crypto_verified": False, "source": os.path.basename(path)},
                _err(type(e).__name__), {})
        if not a.no_redact:
            rep = mgm_lib.redact_report(rep)
        try:
            rec = auditstore.append(a.audit_log, rep)
        except auditstore.StoreError as e:
            print("refused: audit log: %s" % e, file=sys.stderr)
            return 2
        n += 1
        if not a.quiet:
            print("%d\t%s\t%s\t%s" % (rec["seq"], rep["verdict"],
                                      rep["severity"], rep.get("source")))
    if n == 0:
        print("no .eml/.emlx files found", file=sys.stderr)
        return 1
    return 0


def _err(name):
    f = mgm_lib.Findings()
    f.add("analyzer_error", "medium", "analyzer raised; message not assessed",
          error=name)
    return f


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cmd_dns_check(a):
    from mail_guard_offline import dnswatch
    snap = _load(a.snapshot)
    out = {"domain": a.domain, "posture": dnswatch.posture(
        snap, a.domain, [x for x in (a.selectors or "").split(",") if x])}
    if a.policy_file or "_mta-sts." + a.domain in snap.get("txt", {}):
        from mail_guard_offline import dnsdata, transport
        pol = None
        if a.policy_file:
            with open(a.policy_file, encoding="utf-8") as fh:
                pol = fh.read()
        out["mta_sts"] = transport.evaluate_mta_sts(dnsdata.StaticResolver(snap), a.domain, pol)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    worst = {f["severity"] for f in out["posture"]}
    return 4 if worst & {"critical", "high"} else 0


def cmd_dns_diff(a):
    from mail_guard_offline import dnswatch
    ch = dnswatch.diff_snapshots(_load(a.base), _load(a.new))
    print(json.dumps(ch, ensure_ascii=False, indent=1))
    return 4 if any(c["severity"] in ("critical", "high") for c in ch) else 0


def cmd_dns_collect(a):
    """Operator-invoked, read-only DNS queries via dig. Writes a snapshot."""
    from mail_guard_offline import dnswatch
    if os.path.exists(a.out):
        print("refused: %s exists (snapshots are never overwritten)" % a.out, file=sys.stderr)
        return 3
    snap = dnswatch.collect_dig(a.domain, [x for x in (a.selectors or "").split(",") if x], a.server)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, ensure_ascii=False, indent=1)
    print("wrote %s" % a.out)
    return 0


def _read_log(a):
    """(records, ok, problem) from the store, or from a v0.1 log with --legacy."""
    if a.legacy:
        log = mgm_lib.LegacyAuditLog(a.audit_log)
        ok, bad = log.verify()
        return log.read(), ok, (None if ok else "chain BROKEN at seq %s" % bad)
    from mail_guard_offline import auditstore
    records, errors = auditstore.read(a.audit_log)
    return records, not errors, "; ".join(errors) or None


def cmd_list(a):
    records, _, _ = _read_log(a)
    print(mgm_lib.render_list(records))
    return 0


def cmd_report(a):
    records, ok, _ = _read_log(a)
    md = mgm_lib.render_markdown(records, ok)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    return 0 if ok else 2


def cmd_verify(a):
    records, ok, problem = _read_log(a)
    if ok:
        print("chain OK (%d records%s)" % (len(records), ", legacy v0.1" if a.legacy else ""))
    else:
        print("chain BROKEN: %s" % problem)
    return 0 if ok else 2


def main(argv=None):
    p = argparse.ArgumentParser(prog="mgo.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("target")
    s.add_argument("--audit-log", required=True)
    s.add_argument("--config")
    s.add_argument("--no-redact", action="store_true",
                   help="keep addresses/subject verbatim (synthetic test data only)")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--intel", action="store_true",
                   help="add transport + S/MIME/OpenPGP checks (no DNS needed)")
    s.add_argument("--dns-snapshot",
                   help="DNS snapshot JSON: enables local SPF/DKIM/DMARC evaluation")
    d = sub.add_parser("dns-check")
    d.add_argument("--snapshot", required=True)
    d.add_argument("--domain", required=True)
    d.add_argument("--selectors")
    d.add_argument("--policy-file", help="MTA-STS policy text (fetched separately)")
    d = sub.add_parser("dns-diff")
    d.add_argument("base")
    d.add_argument("new")
    d = sub.add_parser("dns-collect", help="OPERATOR ONLY: live read-only DNS queries via dig")
    d.add_argument("--domain", required=True)
    d.add_argument("--selectors")
    d.add_argument("--server")
    d.add_argument("--out", required=True)
    for name in ("list", "report", "verify"):
        q = sub.add_parser(name)
        q.add_argument("--audit-log", required=True)
        q.add_argument("--legacy", action="store_true",
                       help="read a v0.1 (mail_guard_monitor) log, read-only")
        if name == "report":
            q.add_argument("--out")
    a = p.parse_args(argv)
    return {"scan": cmd_scan, "list": cmd_list, "report": cmd_report,
            "verify": cmd_verify, "dns-check": cmd_dns_check, "dns-diff": cmd_dns_diff,
            "dns-collect": cmd_dns_collect}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
