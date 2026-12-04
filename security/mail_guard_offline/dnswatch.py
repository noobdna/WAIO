"""Mail-related DNS posture checks and change (anomaly) detection.

Input: snapshots in dnsdata.StaticResolver JSON format. `diff_snapshots`
compares a baseline with a new snapshot and reports changes to MX, SPF,
DMARC, DKIM selectors, MTA-STS and TLS-RPT. Any change is evidence to
review, not proof of compromise.

`collect_dig` builds a snapshot by running `dig` (read-only DNS queries).
It is NEVER called by the analyzer or the tests; an operator must run it
explicitly (`mgo.py dns-collect`).
"""

import base64
import re
import shutil
import subprocess

from .crypto_prims import DERError, parse_rsa_public_key
from .dkim import parse_tags
from .dmarc import parse_record


def _txts(snap, name):
    return ["".join(t) if isinstance(t, list) else t
            for t in snap.get("txt", {}).get(name.lower(), [])]


def posture(snap, domain, selectors=()):
    """Static weaknesses of a domain's mail-auth DNS."""
    f = []
    spf = [t for t in _txts(snap, domain) if re.match(r"(?i)^v=spf1(\s|$)", t)]
    if not spf:
        f.append(("spf_missing", "medium", "no SPF record"))
    elif len(spf) > 1:
        f.append(("spf_multiple", "high", "multiple SPF records (permerror)"))
    else:
        if re.search(r"(?i)(^|\s)\+?all(\s|$)", spf[0]):
            f.append(("spf_plus_all", "critical", "SPF +all authorizes any sender"))
        elif re.search(r"(?i)(^|\s)\?all(\s|$)", spf[0]):
            f.append(("spf_neutral_all", "medium", "SPF ?all gives no protection"))
        if re.search(r"(?i)\bptr\b", spf[0]):
            f.append(("spf_ptr", "low", "SPF uses deprecated ptr"))
    dm = [r for r in (parse_record(t) for t in _txts(snap, "_dmarc." + domain)) if r]
    from .mgm_lib import org_domain
    org = org_domain(domain)
    if not dm and org != domain:
        dm = [r for r in (parse_record(t) for t in _txts(snap, "_dmarc." + org)) if r]
        if dm:
            f.append(("dmarc_inherited_from_org", "info",
                      "no record at _dmarc.%s; org-domain record _dmarc.%s applies (sp=%s)"
                      % (domain, org, dm[0]["sp"] or dm[0]["p"])))
            if dm[0]["sp"]:
                dm[0] = dict(dm[0], p=dm[0]["sp"])
    if not dm:
        f.append(("dmarc_missing", "high", "no DMARC record"))
    else:
        r = dm[0]
        if r["p"] == "none":
            f.append(("dmarc_p_none", "medium", "DMARC p=none (monitor only, no enforcement)"))
        if r["pct"] < 100:
            f.append(("dmarc_pct_partial", "low", "DMARC pct<100"))
        if not r.get("rua"):
            f.append(("dmarc_no_rua", "low", "DMARC has no aggregate report address"))
    for sel in selectors:
        name = "%s._domainkey.%s" % (sel, domain)
        recs = _txts(snap, name)
        if not recs:
            f.append(("dkim_selector_missing", "medium", "no key at " + name))
            continue
        try:
            t = parse_tags(recs[0])
        except ValueError:
            f.append(("dkim_key_syntax", "medium", "bad key record at " + name))
            continue
        if t.get("p", "") == "":
            f.append(("dkim_key_revoked", "info", "revoked key at " + name))
        elif t.get("k", "rsa").lower() == "rsa":
            try:
                n, _ = parse_rsa_public_key(base64.b64decode(t["p"] + "=" * (-len(t["p"]) % 4)))
                if n.bit_length() < 1024:
                    f.append(("dkim_rsa_lt_1024", "high", "%s RSA %d bits (rejected by verifiers)" % (name, n.bit_length())))
                elif n.bit_length() < 2048:
                    f.append(("dkim_rsa_lt_2048", "medium", "%s RSA %d bits" % (name, n.bit_length())))
            except (DERError, ValueError):
                f.append(("dkim_key_unparsable", "medium", "cannot parse key at " + name))
        if "y" in t.get("t", ""):
            f.append(("dkim_testing_flag", "low", name + " has t=y (testing)"))
    if not _txts(snap, "_mta-sts." + domain):
        f.append(("mta_sts_missing", "low", "no MTA-STS"))
    if not _txts(snap, "_smtp._tls." + domain):
        f.append(("tlsrpt_missing", "low", "no TLS-RPT"))
    return [{"id": i, "severity": s, "reason": r} for i, s, r in f]


def _norm(snap):
    out = {}
    for table in ("txt", "mx", "a", "aaaa"):
        for name, vals in snap.get(table, {}).items():
            vv = []
            for v in vals:
                vv.append("".join(v) if (table == "txt" and isinstance(v, list)) else
                          (tuple(v) if isinstance(v, list) else v))
            out[(table, name.lower())] = sorted(vv, key=str)
    return out


_SEV = {"mx": "high", "spf": "high", "dmarc": "high", "dkim": "medium",
        "mta-sts": "medium", "tlsrpt": "low", "other": "low"}


def _kind(table, name):
    if table == "mx":
        return "mx"
    if name.startswith("_dmarc."):
        return "dmarc"
    if "._domainkey." in name:
        return "dkim"
    if name.startswith("_mta-sts."):
        return "mta-sts"
    if name.startswith("_smtp._tls."):
        return "tlsrpt"
    return "other"


def diff_snapshots(base, new):
    a, b = _norm(base), _norm(new)
    changes = []
    for key in sorted(set(a) | set(b)):
        if a.get(key) == b.get(key):
            continue
        table, name = key
        kind = _kind(table, name)
        if table == "txt" and kind == "other":
            olds = [v for v in a.get(key, []) if str(v).lower().startswith("v=spf1")]
            news = [v for v in b.get(key, []) if str(v).lower().startswith("v=spf1")]
            if olds != news:
                kind = "spf"
        sev = _SEV[kind]
        if kind == "dmarc":
            o = [parse_record(v) for v in a.get(key, [])]
            n = [parse_record(v) for v in b.get(key, [])]
            rank = {"reject": 2, "quarantine": 1, "none": 0, None: -1}
            op = max([rank[r["p"]] for r in o if r] or [-1])
            np_ = max([rank[r["p"]] for r in n if r] or [-1])
            if np_ < op:
                sev = "critical"  # policy weakened
        if kind == "spf" and any(re.search(r"(?i)(^|\s)\+?all(\s|$)", str(v)) for v in b.get(key, [])):
            sev = "critical"
        changes.append({"kind": kind, "table": table, "name": name,
                        "before": [str(x) for x in a.get(key, [])],
                        "after": [str(x) for x in b.get(key, [])], "severity": sev})
    return changes


def parse_dig_txt(lines):
    """`dig +short TXT` output -> TXT strings. Lines without quotes are CNAME
    targets (e.g. a DKIM selector delegated to a provider) and are skipped."""
    vals = []
    for line in lines:
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
        if parts:
            vals.append("".join(parts))
    return vals


def collect_dig(domain, selectors=(), server=None, timeout=5):
    """Operator-invoked, read-only DNS collection via `dig`. Not used in tests."""
    dig = shutil.which("dig")
    if not dig:
        raise RuntimeError("dig not found")
    from .mgm_lib import org_domain
    org = org_domain(domain)
    names = {"txt": [domain, "_dmarc." + domain, "_mta-sts." + domain] +
             (["_dmarc." + org] if org != domain else []) + [
                     "_smtp._tls." + domain] +
             ["%s._domainkey.%s" % (s, domain) for s in selectors],
             "mx": [domain]}
    snap = {"txt": {}, "mx": {}, "_meta": {"collector": "dig", "domain": domain}}

    def run(t, n):
        cmd = [dig, "+short", "+time=%d" % timeout, "+tries=1", t, n]
        if server:
            cmd.insert(1, "@" + server)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * 3)
        return [l for l in p.stdout.splitlines() if l.strip() and not l.startswith(";")]

    for n in names["txt"]:
        vals = parse_dig_txt(run("TXT", n))
        if vals:
            snap["txt"][n] = vals
    for n in names["mx"]:
        mx = []
        for line in run("MX", n):
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit():
                mx.append([int(parts[0]), parts[1].rstrip(".")])
        if mx:
            snap["mx"][n] = mx
    return snap
