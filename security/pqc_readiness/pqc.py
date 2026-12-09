#!/usr/bin/env python3
"""PQC readiness CLI (WAIO-MASTER-001 phase 3). READ ONLY.

  pqc.py inventory --out INV.json [--ssh-dir ~/.ssh] [--cert PATH ...]
                   [--dns-snapshot SNAP --dkim-domain D --dkim-selectors a,b]
                   [--probe-pq-tls]          (loopback-only TLS handshake probe)
  pqc.py assess   --inventory INV.json [--out ASSESS.json]
  pqc.py roadmap  --inventory INV.json [--out ROADMAP.md]
  pqc.py certs    PATH ... [--warn-days 30]  (certificate expiration monitor)

Output files are created exclusively (never overwritten). Exit codes: 0 ok,
1 input error, 3 refused (output exists), 4 high/critical findings.
"""

import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqc_lib as P  # noqa: E402


def _write_new(path, text):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("refused: %s exists" % path, file=sys.stderr)
        return 3
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return 0


def _load(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("inventory")
    i.add_argument("--out", required=True)
    i.add_argument("--ssh-dir", default=os.path.expanduser("~/.ssh"))
    i.add_argument("--sshd-config", action="append",
                   default=None, help="default /etc/ssh/sshd_config and sshd_config.d/*")
    i.add_argument("--hostkey-glob", default="/etc/ssh/ssh_host_*_key.pub")
    i.add_argument("--cert", action="append", default=[])
    i.add_argument("--dns-snapshot")
    i.add_argument("--dkim-domain")
    i.add_argument("--dkim-selectors", default="")
    i.add_argument("--probe-pq-tls", action="store_true")
    for n in ("assess", "roadmap"):
        s = sub.add_parser(n)
        s.add_argument("--inventory", required=True)
        s.add_argument("--out")
    c = sub.add_parser("certs")
    c.add_argument("paths", nargs="+")
    c.add_argument("--warn-days", type=int, default=30)
    a = ap.parse_args(argv)

    if a.cmd == "inventory":
        if os.path.exists(a.out):
            print("refused: %s exists" % a.out, file=sys.stderr)
            return 3
        snap = _load(a.dns_snapshot) if a.dns_snapshot else None
        with tempfile.TemporaryDirectory() as wd:
            inv = P.build_inventory(
                a.ssh_dir, a.sshd_config or ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*"],
                a.hostkey_glob, a.cert, snap, a.dkim_domain,
                [x for x in a.dkim_selectors.split(",") if x], a.probe_pq_tls, wd)
        return _write_new(a.out, json.dumps(inv, ensure_ascii=False, indent=1))
    if a.cmd in ("assess", "roadmap"):
        items, findings, agility, summary = P.assess(_load(a.inventory))
        if a.cmd == "assess":
            text = json.dumps({"summary": summary, "agility": agility, "findings": findings,
                               "items": items}, ensure_ascii=False, indent=1)
        else:
            text = P.roadmap_md(items, findings, agility, summary)
        if a.out:
            rc = _write_new(a.out, text)
            if rc:
                return rc
        else:
            print(text)
        return 4 if any(f["severity"] in ("high", "critical") for f in findings) else 0
    if a.cmd == "certs":
        rows, bad = [], False
        for it in P.collect_certs(a.paths):
            fs = [f for f in it["cert_findings"] if f["id"] != "cert_quantum_vulnerable"]
            fs = [f for f in fs if f["id"] != "cert_expiring"] + \
                 ([{"id": "cert_expiring", "severity": "medium",
                    "reason": "expires in %d days" % it["days_left"]}]
                  if it["days_left"] is not None and 0 <= it["days_left"] <= a.warn_days else [])
            bad |= any(f["severity"] in ("high", "critical") for f in fs)
            rows.append({"asset": it["asset"], "not_after": it["not_after"], "days_left": it["days_left"],
                         "algorithm": it["family"], "bits": it["bits"],
                         "signature_algorithm": it["signature_algorithm"], "findings": fs})
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        if not rows:
            print("no certificates found", file=sys.stderr)
            return 1
        return 4 if bad else 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
