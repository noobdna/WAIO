"""MAIL GUARD INTELLIGENCE: header analysis + local authentication + transport
+ signature checks, combined into one evidence-based report.

Principle: authentication or signature success never lowers the score.
It only removes the corresponding failure finding. A fully authenticated
message with risky content stays suspicious.
"""

import email
import email.policy
import re

from . import dkim
from . import dmarc
from . import mgm_lib
from . import sigparts
from . import spf
from . import transport
from .dnsdata import NoResolver

INTEL_VERSION = "0.2.0"


def _boundary_index(details, cfg):
    """Index (newest-first) of our boundary Received: the lowest hop of the
    unbroken run of our own hops at the top. None if the top hop is not ours."""
    suffixes = [s.lower() for s in cfg["trusted_receiver_suffixes"]]
    idx = None
    for i, hop in enumerate(details.get("received_path", [])):
        by = hop.get("by", "")
        if any(by == s or by.endswith("." + s) for s in suffixes):
            idx = i
        else:
            break
    return idx


def _boundary_hop(details, cfg):
    idx = _boundary_index(details, cfg)
    return None if idx is None else details["received_path"][idx]


def analyze(raw, cfg=None, resolver=None, envelope=None, source_name=None, now=None):
    full_cfg = dict(mgm_lib.DEFAULT_CONFIG, **{k: v for k, v in (cfg or {}).items()
                                               if k in mgm_lib.DEFAULT_CONFIG})
    extra_cfg = {k: v for k, v in (cfg or {}).items() if k not in mgm_lib.DEFAULT_CONFIG}
    rep = mgm_lib.analyze_bytes(raw, {k: v for k, v in (cfg or {}).items()
                                      if k in mgm_lib.DEFAULT_CONFIG}, source_name)
    rep["intel_version"] = INTEL_VERSION
    if rep["verdict"] == "not_assessed":
        return rep
    f = mgm_lib.Findings()
    f.items = list(rep["findings"])
    details = rep["details"]
    hdr = details["headers"]
    from_dom = hdr["from_domain"]
    msg = email.message_from_bytes(raw, policy=email.policy.default)

    # ---- envelope (client IP / MAIL FROM / HELO)
    env = dict(envelope or {})
    hop = _boundary_hop(details, full_cfg)
    if "ip" not in env and hop and hop.get("ips"):
        # parse_received puts the TCP peer address first, the HELO literal after
        env["ip"] = hop["ips"][0]
        env["ip_source"] = "boundary Received header" + (
            "" if hop.get("peer_ips") else " (no TCP-info; HELO literal)")
    if "helo" not in env and hop:
        env["helo"] = hop.get("from", "")
    if "mail_from" not in env:
        rp = mgm_lib.parse_addresses(mgm_lib.header_values(msg, "Return-Path"))
        env["mail_from"] = rp[0][1] if rp and rp[0][1] else ""
    local = {"dns_source": None, "spf": None, "dkim": [], "dmarc": None,
             "envelope": {k: env.get(k) for k in ("ip", "ip_source", "helo")},
             "note": "computed locally from the message bytes and the supplied DNS data; "
                     "valid only to the extent that DNS data is current and authentic"}

    if resolver is not None and not isinstance(resolver, NoResolver):
        meta = getattr(resolver, "data", {}).get("_meta", {})
        local["dns_source"] = meta or "snapshot"
        # SPF
        s = spf.evaluate(resolver, env.get("ip"), env.get("mail_from"), env.get("helo"))
        local["spf"] = {k: s[k] for k in ("result", "domain", "reason", "lookups", "notes")}
        if s["result"] in ("fail", "softfail", "permerror"):
            f.add("local_spf_" + s["result"], "high" if s["result"] == "fail" else "medium",
                  "SPF re-evaluated locally: " + s["result"], domain=s["domain"],
                  ip=env.get("ip"), detail=s["reason"])
        for note in s["notes"]:
            if "+all" in note:
                f.add("spf_record_plus_all", "high", "sender SPF record authorizes any host",
                      domain=s["domain"])
        # DKIM
        sigs = dkim.verify_all(raw, resolver, now)
        local["dkim"] = sigs
        for sg in sigs:
            if sg["result"] == "fail":
                f.add("local_dkim_fail", "medium", "DKIM signature failed local verification",
                      d=sg["d"], s=sg["s"], detail=sg["reason"])
            elif sg["result"] == "permerror":
                f.add("local_dkim_permerror", "low", "DKIM signature unusable",
                      d=sg["d"], detail=sg["reason"])
            if "unsigned_body_content" in sg["flags"] and sg["result"] == "pass":
                f.add("dkim_body_length_unsigned_content", "high",
                      "DKIM l= leaves part of the body unsigned; appended content is "
                      "not covered by the signature", d=sg["d"])
            if "unsigned_extra_from" in sg["flags"] and sg["result"] == "pass":
                f.add("dkim_unsigned_extra_from", "critical",
                      "an extra From header is not covered by the DKIM signature "
                      "(header injection)", d=sg["d"])
            if "weak_rsa_key" in sg["flags"]:
                f.add("dkim_weak_rsa_key", "low", "DKIM key < 2048 bits",
                      d=sg["d"], bits=sg["key_bits"])
        # DMARC
        dm = dmarc.evaluate(resolver, from_dom, s["result"], s["domain"], sigs)
        local["dmarc"] = dm
        if dm["result"] == "fail":
            sev = "high" if dm["policy"] in ("quarantine", "reject") else "medium"
            f.add("local_dmarc_fail", sev, "DMARC evaluated locally: fail",
                  policy=dm["policy"], disposition_if_enforcing=dm["disposition"],
                  detail=dm["reason"])
        # we now have our own results: the "unknown" finding becomes info
        for it in f.items:
            if it["id"] == "no_trusted_auth_results":
                it["severity"] = "info"
                it["reason"] += " (local evaluation performed instead)"
        # disagreement with the receiver's report
        ar = details["auth"]
        for method, mine in (("dmarc", dm["result"]), ("spf", s["result"])):
            theirs = ar.get(method)
            if theirs == "pass" and mine in ("fail", "permerror"):
                f.add("receiver_vs_local_disagree", "high",
                      "receiver reported %s=pass but local evaluation says %s" % (method, mine),
                      method=method, receiver=theirs, local=mine)
    else:
        local["note"] = "no DNS data supplied: SPF/DKIM/DMARC not evaluated locally (NOT_VERIFIED)"

    # ---- transport
    rcv = mgm_lib.header_values(msg, "Received")
    hops = transport.received_tls(rcv)
    details["transport"] = hops[:20]
    bidx = _boundary_index(details, full_cfg)
    if bidx is None:
        bidx = -1  # no own boundary hop: judge no hop as "the hop into our MX"
    for fid, sev, reason, ev in transport.tls_findings(hops, bidx):
        f.add(fid, sev, reason, **ev)

    # ---- signatures (S/MIME, OpenPGP, fake claims)
    texts = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html") and not part.is_multipart():
            try:
                texts.append(part.get_content())
            except Exception:
                pass
    body_text = re.sub(r"<[^>]+>", " ", " ".join(texts))[:mgm_lib.MAX_TEXT_SCAN]
    sf, ssum = sigparts.findings(msg, raw, hdr.get("from"), body_text, extra_cfg)
    for fid, sev, reason, ev in sf:
        f.add(fid, sev, reason, **ev)
    details["signatures"] = ssum
    details["local_auth"] = local

    authenticated = bool(local.get("dmarc") and local["dmarc"]["result"] == "pass") or \
        (details["auth"].get("dmarc") == "pass")
    signed_ok = bool(ssum.get("smime") and ssum["smime"]["signature"] == "pass")
    details["authenticated_or_signed"] = authenticated or signed_ok
    out = mgm_lib._finish(rep, f, details)
    out["authenticated_but_risky"] = details["authenticated_or_signed"] and \
        out["verdict"] in ("suspicious", "likely_malicious")
    return out
