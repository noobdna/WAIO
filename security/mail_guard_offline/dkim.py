"""DKIM signature verification (RFC 6376, RFC 8301, RFC 8463).

Real cryptographic verification of rsa-sha256 and ed25519-sha256 against a
public key obtained from a resolver (dnsdata.StaticResolver snapshot).
rsa-sha1 is reported as `fail` per RFC 8301 (not accepted).

A DKIM pass proves only that the signing domain (d=) vouched for the signed
header fields and body. It does NOT prove the message is safe and says
nothing about the visible From unless d= aligns with it (DMARC).
"""

import hashlib
import re
import time

from .crypto_prims import (DERError, b64, ed25519_verify, parse_rsa_public_key,
                          rsa_pkcs1v15_verify)
from .dnsdata import DNSTempError

MIN_RSA_BITS = 1024      # RFC 8301: verifiers MUST NOT accept < 1024
WEAK_RSA_BITS = 2048     # flag below this


def to_crlf(raw):
    """Normalize bare LF / CR line endings to CRLF (exports often use LF)."""
    return re.sub(rb"\r?\n|\r(?!\n)", b"\r\n", raw)


def split_message(raw):
    """-> (list of raw header field bytes incl. trailing CRLF, body bytes)."""
    raw = to_crlf(raw)
    idx = raw.find(b"\r\n\r\n")
    if idx < 0:
        head, body = raw, b""
        if not head.endswith(b"\r\n"):
            head += b"\r\n"
    else:
        head, body = raw[:idx + 2], raw[idx + 4:]
    fields, cur = [], b""
    for line in head.split(b"\r\n")[:-1]:
        if line[:1] in (b" ", b"\t") and cur:
            cur += line + b"\r\n"
        else:
            if cur:
                fields.append(cur)
            cur = line + b"\r\n"
    if cur:
        fields.append(cur)
    return fields, body


def field_name(f):
    return f.split(b":", 1)[0].strip().lower()


def canon_header(f, alg):
    if alg == "simple":
        return f
    name, _, value = f.partition(b":")
    value = re.sub(rb"\r\n(?=[ \t])", b"", value)
    value = re.sub(rb"[ \t]+", b" ", value).strip(b" \t\r\n")
    return name.strip().lower() + b":" + value + b"\r\n"


def canon_body(body, alg, length=None):
    if alg == "simple":
        b = re.sub(rb"(\r\n)*$", b"", body) + b"\r\n"
    else:
        lines = body.split(b"\r\n")
        lines = [re.sub(rb"[ \t]+", b" ", ln).rstrip(b" \t") for ln in lines]
        b = b"\r\n".join(lines)
        b = re.sub(rb"(\r\n)*$", b"", b)
        b = b + b"\r\n" if b else b""
    if length is not None:
        b = b[:length]
    return b


def parse_tags(value):
    tags = {}
    for part in value.split(";"):
        if "=" not in part:
            if part.strip():
                raise ValueError("malformed tag")
            continue
        k, _, v = part.partition("=")
        k = k.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", k):
            raise ValueError("bad tag name")
        if k in tags:
            raise ValueError("duplicate tag " + k)
        tags[k] = v.strip()
    return tags


def _strip_b_value(field_bytes):
    """Remove the b= tag value, keeping all other bytes (RFC 6376 3.7)."""
    return re.sub(rb"(\bb[ \t\r\n]*=)[^;]*", rb"\1", field_bytes, count=1)


def get_key(resolver, selector, domain):
    name = "%s._domainkey.%s" % (selector, domain)
    try:
        recs = resolver.txt(name)
    except DNSTempError:
        return None, "temperror", "key lookup failed (DNS temporary error)"
    recs = ["".join(r) if isinstance(r, list) else r for r in recs]
    recs = [r for r in recs if r.strip()]
    if not recs:
        return None, "permerror", "no key record at " + name
    if len(recs) > 1:
        return None, "permerror", "multiple key records at " + name
    try:
        t = parse_tags(recs[0])
    except ValueError as e:
        return None, "permerror", "key record syntax: %s" % e
    if t.get("v", "DKIM1") != "DKIM1":
        return None, "permerror", "key record v= is not DKIM1"
    if "p" not in t:
        return None, "permerror", "key record has no p="
    if t["p"] == "":
        return None, "permerror", "key revoked (empty p=)"
    t["_name"] = name
    return t, None, None


def verify_signature(fields, body, sig_index, resolver, now=None):
    """Verify the DKIM-Signature at fields[sig_index]. Returns dict."""
    now = time.time() if now is None else now
    raw_sig = fields[sig_index]
    value = raw_sig.split(b":", 1)[1].decode("utf-8", "replace")
    res = {"result": "permerror", "reason": "", "d": None, "s": None,
           "a": None, "key_bits": None, "flags": []}
    try:
        tags = parse_tags(value)
    except ValueError as e:
        res["reason"] = "signature syntax: %s" % e
        return res
    d = tags.get("d", "").lower().rstrip(".")
    s = tags.get("s", "")
    a = tags.get("a", "").lower()
    res.update(d=d or None, s=s or None, a=a or None)
    for req in ("v", "a", "b", "bh", "d", "h", "s"):
        if req not in tags:
            res["reason"] = "missing required tag %s=" % req
            return res
    if tags["v"] != "1":
        res["reason"] = "unsupported v="
        return res
    hlist = [h.strip().lower() for h in tags["h"].split(":") if h.strip()]
    if "from" not in hlist:
        res["reason"] = "h= does not include From"
        return res
    if "i" in tags:
        idom = tags["i"].split("@")[-1].lower().rstrip(".")
        if not (idom == d or idom.endswith("." + d)):
            res["reason"] = "i= domain is not d= or a subdomain"
            return res
    if "x" in tags:
        try:
            if int(tags["x"]) < now:
                res["result"], res["reason"] = "fail", "signature expired (x=)"
                return res
        except ValueError:
            res["reason"] = "bad x="
            return res
    if "t" in tags and "x" in tags:
        try:
            if int(tags["x"]) < int(tags["t"]):
                res["reason"] = "x= earlier than t="
                return res
        except ValueError:
            pass
    c = tags.get("c", "simple/simple").lower()
    hc, _, bc = c.partition("/")
    bc = bc or "simple"
    if hc not in ("simple", "relaxed") or bc not in ("simple", "relaxed"):
        res["reason"] = "unknown canonicalization"
        return res
    length = None
    if "l" in tags:
        try:
            length = int(tags["l"])
        except ValueError:
            res["reason"] = "bad l="
            return res
        res["flags"].append("body_length_limit")
    if a == "rsa-sha1":
        res["result"], res["reason"] = "fail", "rsa-sha1 is not accepted (RFC 8301)"
        res["flags"].append("weak_algorithm")
        return res
    if a not in ("rsa-sha256", "ed25519-sha256"):
        res["result"], res["reason"] = "neutral", "unsupported algorithm " + a
        return res

    key, kerr, kreason = get_key(resolver, s, d)
    if key is None:
        res["result"], res["reason"] = kerr, kreason
        return res
    k = key.get("k", "rsa").lower()
    if (a.startswith("rsa") and k != "rsa") or (a.startswith("ed25519") and k != "ed25519"):
        res["reason"] = "key type %s does not match a=%s" % (k, a)
        return res
    if "h" in key and "sha256" not in [x.strip() for x in key["h"].split(":")]:
        res["reason"] = "key h= does not allow sha256"
        return res
    if "y" in [x.strip() for x in key.get("t", "").split(":")]:
        res["flags"].append("key_testing_mode")
    if "s" in [x.strip() for x in key.get("t", "").split(":")] and "i" in tags:
        if tags["i"].split("@")[-1].lower().rstrip(".") != d:
            res["reason"] = "key t=s forbids subdomain i="
            return res

    # body hash
    cbody = canon_body(body, bc, None)
    if length is not None and length < len(cbody):
        res["flags"].append("unsigned_body_content")
    cbody = cbody[:length] if length is not None else cbody
    bh = hashlib.sha256(cbody).digest()
    try:
        if bh != b64(tags["bh"]):
            res["result"], res["reason"] = "fail", "body hash mismatch"
            return res
    except ValueError:
        res["reason"] = "bad bh= encoding"
        return res

    # header hash input: pick fields bottom-up per name
    pool = {}
    for i, f in enumerate(fields):
        if i == sig_index:
            continue
        pool.setdefault(field_name(f).decode("latin-1"), []).append(f)
    data = b""
    for name in hlist:
        lst = pool.get(name)
        if lst:
            data += canon_header(lst.pop(), hc)
    sigf = canon_header(_strip_b_value(raw_sig), hc)
    data += sigf.rstrip(b"\r\n") if hc == "relaxed" else re.sub(rb"\r\n$", b"", sigf)
    # oversigning check: unsigned extra From instance is a known attack
    signed_from = hlist.count("from")
    actual_from = sum(1 for f in fields if field_name(f) == b"from")
    if actual_from > signed_from:
        res["flags"].append("unsigned_extra_from")

    try:
        sig = b64(tags["b"])
    except ValueError:
        res["reason"] = "bad b= encoding"
        return res
    try:
        pub = b64(key["p"])
    except ValueError:
        res["reason"] = "bad key p= encoding"
        return res
    if a == "rsa-sha256":
        try:
            n, e = parse_rsa_public_key(pub)
        except DERError as ex:
            res["reason"] = "bad RSA key: %s" % ex
            return res
        res["key_bits"] = n.bit_length()
        if n.bit_length() < MIN_RSA_BITS:
            res["result"], res["reason"] = "fail", "RSA key < 1024 bits (RFC 8301)"
            return res
        if n.bit_length() < WEAK_RSA_BITS:
            res["flags"].append("weak_rsa_key")
        ok = rsa_pkcs1v15_verify(n, e, sig, data, "sha256")
    else:
        res["key_bits"] = 256
        ok = ed25519_verify(pub, hashlib.sha256(data).digest(), sig)
    res["result"] = "pass" if ok else "fail"
    res["reason"] = "signature verified" if ok else "signature does not verify"
    return res


def verify_all(raw, resolver, now=None):
    fields, body = split_message(raw)
    out = []
    for i, f in enumerate(fields):
        if field_name(f) == b"dkim-signature":
            out.append(verify_signature(fields, body, i, resolver, now))
    return out
