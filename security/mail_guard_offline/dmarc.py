"""DMARC policy evaluation (RFC 7489) from our own SPF/DKIM results.

Record discovery: _dmarc.<From domain>, falling back to _dmarc.<org domain>.
Alignment: adkim/aspf relaxed (org domain) or strict (exact).
Policy: p / sp / pct. The *disposition* is reported only (MONITOR ONLY);
nothing is rejected or quarantined.

A DMARC pass proves only that the visible From domain authorized this
mail path. A domain an attacker owns passes DMARC easily, so a pass is
not evidence of safety.
"""

import re

from .dnsdata import DNSTempError
from .mgm_lib import org_domain


def parse_record(txt):
    if not re.match(r"(?i)^\s*v\s*=\s*DMARC1\s*(;|$)", txt):
        return None
    tags = {}
    for part in txt.split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip().lower()] = v.strip()
    p = tags.get("p", "").lower()
    rec = {
        "p": p if p in ("none", "quarantine", "reject") else None,
        "sp": tags.get("sp", "").lower() or None,
        "adkim": "s" if tags.get("adkim", "r").lower() == "s" else "r",
        "aspf": "s" if tags.get("aspf", "r").lower() == "s" else "r",
        "pct": 100, "rua": tags.get("rua"), "ruf": tags.get("ruf"),
        "raw": txt,
    }
    try:
        rec["pct"] = max(0, min(100, int(tags.get("pct", "100"))))
    except ValueError:
        pass
    return rec


def discover(resolver, from_domain):
    """-> (record or None, source_domain, error)"""
    tried = []
    for dom in [from_domain, org_domain(from_domain)]:
        if not dom or dom in tried:
            continue
        tried.append(dom)
        try:
            txts = resolver.txt("_dmarc." + dom)
        except DNSTempError:
            return None, dom, "temperror"
        txts = ["".join(t) if isinstance(t, list) else t for t in txts]
        recs = [r for r in (parse_record(t) for t in txts) if r]
        if len(recs) > 1:
            return None, dom, "permerror: multiple DMARC records"
        if recs:
            if recs[0]["p"] is None:
                # RFC 7489 6.6.3: invalid p with rua -> treat as none
                recs[0]["p"] = "none"
                recs[0]["invalid_p"] = True
            return recs[0], dom, None
    return None, from_domain, None


def _aligned(a, b, mode):
    if not a or not b:
        return False
    a, b = a.lower().rstrip("."), b.lower().rstrip(".")
    return a == b if mode == "s" else org_domain(a) == org_domain(b)


def evaluate(resolver, from_domain, spf_result, spf_domain, dkim_results):
    out = {"result": "none", "policy": None, "disposition": "none",
           "record_domain": None, "spf_aligned": False, "dkim_aligned": False,
           "reason": "", "record": None}
    if not from_domain:
        out.update(result="permerror", reason="no From domain")
        return out
    rec, src, err = discover(resolver, from_domain)
    out["record_domain"] = src
    if err:
        out.update(result=err.split(":")[0], reason=err)
        return out
    if rec is None:
        out.update(reason="no DMARC record")
        return out
    out["record"] = {k: v for k, v in rec.items() if k != "raw"}
    is_sub = from_domain.lower() != src.lower() and src == org_domain(from_domain)
    policy = (rec["sp"] if is_sub and rec["sp"] in ("none", "quarantine", "reject")
              else rec["p"])
    out["policy"] = policy
    out["spf_aligned"] = spf_result == "pass" and _aligned(spf_domain, from_domain, rec["aspf"])
    out["dkim_aligned"] = any(r.get("result") == "pass" and
                              _aligned(r.get("d"), from_domain, rec["adkim"])
                              for r in dkim_results)
    if out["spf_aligned"] or out["dkim_aligned"]:
        out.update(result="pass", reason="aligned %s pass" % (
            "SPF" if out["spf_aligned"] else "DKIM"))
    else:
        out.update(result="fail", reason="no aligned SPF or DKIM pass")
        out["disposition"] = policy if rec["pct"] >= 100 else "%s (pct=%d)" % (policy, rec["pct"])
    return out
