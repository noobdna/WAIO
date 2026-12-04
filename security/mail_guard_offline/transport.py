"""SMTP transport security: TLS evidence in Received, MTA-STS, TLS-RPT.

What a stored message can tell us is limited: the TLS evidence in
Received headers is whatever each MTA chose to write, and headers below
our boundary can be forged. Results here are labelled `header_reported`.

MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) are evaluated from supplied
data (a DNS snapshot plus the policy file text). This module never
fetches https://mta-sts.<domain>/.well-known/mta-sts.txt itself.
"""

import re

from .dnsdata import DNSTempError

_TLS_VER_RE = re.compile(r"(?i)\b(?:version=|using\s+)?(TLS\s?v?1(?:\.[0-3])?|SSLv[23])\b")
_WITH_RE = re.compile(r"(?i)\bwith\s+(E?SMTPS?A?|UTF8SMTPS?A?|LMTPS?A?|HTTPS?|local)\b")


def received_tls(received_values):
    """One entry per Received header, newest first."""
    hops = []
    for v in received_values:
        flat = " ".join(v.split())
        w = _WITH_RE.search(flat)
        proto = w.group(1).upper() if w else None
        ver = _TLS_VER_RE.search(flat)
        version = None
        if ver:
            version = re.sub(r"(?i)tls\s?v?", "TLSv", ver.group(1)).replace("SSLV", "SSLv")
            if version == "TLSv1":
                version = "TLSv1.0"
        cipher = re.search(r"(?i)cipher=([A-Z0-9_-]+)", flat)
        tls = bool(version) or bool(proto and ("S" in proto.replace("SMTP", "").replace("LMTP", "")
                                               or proto.endswith("SMTPS") or proto.endswith("SMTPSA")))
        hops.append({"protocol": proto, "tls": tls, "tls_version": version,
                     "cipher": cipher.group(1) if cipher else None,
                     "source": "header_reported"})
    return hops


def tls_findings(hops, boundary_index=0):
    """Findings for the hop that delivered to our boundary + weak versions."""
    out = []
    if hops and 0 <= boundary_index < len(hops):
        h = hops[boundary_index]
        if h["protocol"] and not h["tls"]:
            out.append(("smtp_no_tls_at_boundary", "low",
                        "the hop into our MX did not record TLS", {"protocol": h["protocol"]}))
    for i, h in enumerate(hops):
        if h["tls_version"] in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"):
            out.append(("smtp_weak_tls_version", "low",
                        "a hop reports an obsolete TLS version",
                        {"hop": i, "version": h["tls_version"]}))
    return out


# ------------------------------------------------------------- MTA-STS

def parse_sts_policy(text):
    pol = {"version": None, "mode": None, "mx": [], "max_age": None, "errors": []}
    for line in text.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            continue
        if ":" not in line:
            pol["errors"].append("malformed line")
            continue
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "version":
            pol["version"] = v
        elif k == "mode":
            pol["mode"] = v
        elif k == "mx":
            pol["mx"].append(v.lower())
        elif k == "max_age":
            try:
                pol["max_age"] = int(v)
            except ValueError:
                pol["errors"].append("bad max_age")
    if pol["version"] != "STSv1":
        pol["errors"].append("version is not STSv1")
    if pol["mode"] not in ("enforce", "testing", "none"):
        pol["errors"].append("bad mode")
    if pol["max_age"] is None or not (0 <= pol["max_age"] <= 31557600):
        pol["errors"].append("max_age missing or out of range")
    if pol["mode"] in ("enforce", "testing") and not pol["mx"]:
        pol["errors"].append("no mx patterns")
    return pol


def mx_matches(pattern, host):
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host.count(".") == pattern.count(".")
    return pattern == host


def evaluate_mta_sts(resolver, domain, policy_text=None):
    """Assess MTA-STS + TLS-RPT posture of `domain` from supplied data."""
    out = {"domain": domain, "sts_txt": None, "sts_id": None, "policy": None,
           "tlsrpt": None, "mx": [], "status": "NOT_DEPLOYED", "issues": []}
    try:
        txts = resolver.txt("_mta-sts." + domain)
        out["mx"] = [h for _, h in sorted(resolver.mx(domain))]
        rpt = resolver.txt("_smtp._tls." + domain)
    except DNSTempError:
        out["status"] = "TEMPERROR"
        return out
    txts = ["".join(t) if isinstance(t, list) else t for t in txts]
    sts = [t for t in txts if re.match(r"(?i)^v=STSv1\s*;", t)]
    rpt = [("".join(t) if isinstance(t, list) else t) for t in rpt]
    rpt = [t for t in rpt if re.match(r"(?i)^v=TLSRPTv1\s*;", t)]
    if rpt:
        out["tlsrpt"] = rpt[0]
        rua = re.search(r"(?i)rua=([^;]+)", rpt[0])
        if not rua or not re.match(r"(?i)\s*(mailto:|https:)", rua.group(1)):
            out["issues"].append("TLS-RPT rua missing or not mailto:/https:")
    else:
        out["issues"].append("no TLS-RPT record (_smtp._tls)")
    if len(sts) > 1:
        out["status"] = "INVALID"
        out["issues"].append("multiple _mta-sts records")
        return out
    if not sts:
        out["issues"].append("no MTA-STS record (_mta-sts)")
        return out
    out["sts_txt"] = sts[0]
    m = re.search(r"(?i)\bid=([A-Za-z0-9]{1,32})\b", sts[0])
    out["sts_id"] = m.group(1) if m else None
    if not m:
        out["issues"].append("MTA-STS TXT has no valid id=")
    if policy_text is None:
        out["status"] = "TXT_ONLY_POLICY_NOT_FETCHED"
        out["issues"].append("policy file not supplied (not fetched: offline)")
        return out
    pol = parse_sts_policy(policy_text)
    out["policy"] = pol
    if pol["errors"]:
        out["status"] = "INVALID"
        out["issues"] += pol["errors"]
        return out
    unmatched = [h for h in out["mx"] if not any(mx_matches(p, h) for p in pol["mx"])]
    if unmatched and pol["mode"] == "enforce":
        out["issues"].append("MX hosts not covered by enforce policy: %s" % unmatched)
        out["status"] = "ENFORCE_MISMATCH"
    else:
        out["status"] = pol["mode"].upper()
    if pol["mode"] == "testing":
        out["issues"].append("policy in testing mode (no enforcement)")
    return out
