"""MAIL GUARD monitor -- offline .eml analyzer (WAIO-MG-001).

MONITOR ONLY. This module reads RFC 5322 / MIME messages from bytes and
returns findings. It never deletes, moves, quarantines, forwards or sends
mail, never opens a network connection (no DNS, no URL fetch), and never
modifies its input files.

IMPORTANT LIMITATION: SPF/DKIM/DMARC values come from Authentication-Results
headers written by a receiving server. They are *reported* results, not a
cryptographic verification done here. Every report carries
`crypto_verified: false` so a consumer cannot mistake one for the other.
DKIM-Signature headers are parsed (d=, s=, a=) but signatures are NOT
verified (no dkimpy, no DNS).

Python 3.9+, standard library only.
"""

import email
import email.header
import email.policy
import email.utils
import hashlib
import html
import ipaddress
import json
import os
import re
import urllib.parse

VERSION = "0.2.0"
MAX_EML_BYTES = 25 * 1024 * 1024
MAX_TEXT_SCAN = 2 * 1024 * 1024

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_SCORE = {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}

DEFAULT_CONFIG = {
    # authserv-ids whose Authentication-Results we believe (our own MX).
    "trusted_authserv_ids": ["mx.cloudflare.net"],
    # suffixes of the `by` host of Received headers added by our own MX
    # boundary. A trusted A-R must sit above the first Received whose `by`
    # is NOT one of these (i.e. it was added at or after our boundary).
    "trusted_receiver_suffixes": ["cloudflare.net", "mx.cloudflare.net"],
    "shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                   "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "t.ly",
                   "s.id", "shorturl.at", "rb.gy"],
    "suspicious_tlds": ["zip", "mov", "top", "xyz", "click", "country",
                        "gq", "tk", "ml", "cf", "ga", "work", "support",
                        "rest", "cam"],
    # brands commonly impersonated; matched as a label inside a URL host
    # that does not belong to the brand's own org domain.
    "brands": {"paypal": ["paypal.com"], "apple": ["apple.com", "icloud.com"],
               "amazon": ["amazon.com", "amazon.co.jp"],
               "microsoft": ["microsoft.com", "live.com", "office.com"],
               "rakuten": ["rakuten.co.jp", "rakuten.com"],
               "google": ["google.com"], "smbc": ["smbc.co.jp"],
               "mufg": ["mufg.jp"], "docomo": ["docomo.ne.jp"]},
    "dangerous_ext": ["exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta",
                      "bat", "cmd", "com", "pif", "msi", "lnk", "iso", "img",
                      "html", "htm", "svg", "one", "jar", "ps1", "docm",
                      "xlsm", "pptm", "cab", "vhd", "vhdx"],
    "archive_ext": ["zip", "rar", "7z", "gz", "tar", "ace"],
    "max_received_hops": 20,
    # RFC 5737 / 3849 documentation ranges are never valid on the public
    # Internet. True only for synthetic fixtures.
    "allow_documentation_ips": False,
    # Your own / partner domains; lookalikes of these are flagged high.
    "protected_domains": [],
    "clock_skew_seconds": 900,
}

# Second-level labels under which registrations happen at the third level.
_MULTI_SUFFIX = {
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ad.jp", "ed.jp", "gr.jp",
    "lg.jp", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
    "org.au", "co.nz", "com.br", "com.cn", "com.tw", "co.kr", "com.sg",
    "co.in", "com.hk",
}
# Shared hosting: each customer subdomain is its own "organization".
_SHARED_HOSTING = {
    "github.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
    "herokuapp.com", "web.app", "firebaseapp.com", "azurewebsites.net",
    "blogspot.com", "glitch.me", "onrender.com", "r2.dev",
    "appspot.com", "s3.amazonaws.com", "web.core.windows.net",
}


# --------------------------------------------------------------- helpers

def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def _sev_max(a, b):
    return a if SEVERITY_ORDER.index(a) >= SEVERITY_ORDER.index(b) else b


def norm_domain(d):
    if not d:
        return ""
    d = d.strip().strip(".").lower()
    d = d.strip("[]<>")
    try:
        # IDNA-decode to compare consistently; keep ascii (xn--) form.
        d = d.encode("idna").decode("ascii") if not d.isascii() else d
    except (UnicodeError, ValueError):
        pass
    return d


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def org_domain(d):
    """Approximate organizational domain (no PSL available offline)."""
    d = norm_domain(d)
    if not d or is_ip(d):
        return d
    labels = d.split(".")
    for shared in _SHARED_HOSTING:
        if d == shared:
            return d
        if d.endswith("." + shared):
            n = shared.count(".") + 2
            return ".".join(labels[-n:])
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def relaxed_aligned(a, b):
    a, b = org_domain(a), org_domain(b)
    return bool(a) and a == b


def addr_domain(addr):
    if not addr or "@" not in addr:
        return ""
    return norm_domain(addr.rsplit("@", 1)[1])


def header_values(msg, name):
    """Decoded header values; falls back to raw text when the stdlib
    header parser raises on malformed input (e.g. 3.9 Date parsing)."""
    try:
        return [str(v) for v in (msg.get_all(name, []) or [])]
    except Exception:
        pass
    out = []
    lname = name.lower()
    for k, v in msg.raw_items():
        if k.lower() != lname:
            continue
        try:
            out.append(str(email.header.make_header(email.header.decode_header(str(v)))))
        except Exception:
            out.append(str(v))
    return out


_ADDR_RE = re.compile(r"[A-Za-z0-9._%+=!#$&'*/?^`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def parse_addresses(values):
    """Return list of (display_name, addr) from header strings."""
    pairs = email.utils.getaddresses(values)
    out = []
    for name, addr in pairs:
        if addr or name:
            out.append((name or "", (addr or "").strip()))
    return out


# --------------------------------------------------- Authentication-Results

_AR_METHOD_RE = re.compile(
    r"(?:^|;)\s*(spf|dkim|dmarc|arc|auth|iprev|bimi)\s*=\s*([A-Za-z]+)([^;]*)",
    re.IGNORECASE)
_AR_PROP_RE = re.compile(r"\b((?:smtp|header|policy|body)\.[A-Za-z-]+)\s*=\s*"
                         r"(?![A-Za-z]+\.[A-Za-z-]+\s*=)"  # empty value: don't eat next prop
                         r"(\"[^\"]*\"|[^\s;()]+)", re.IGNORECASE)


def _strip_comments(s):
    prev = None
    while prev != s:
        prev = s
        s = re.sub(r"\([^()]*\)", " ", s)
    return s


def parse_auth_results(value):
    """Parse one Authentication-Results header (RFC 8601, tolerant)."""
    v = _strip_comments(value.replace("\r", " ").replace("\n", " "))
    authserv, _, rest = v.partition(";")
    authserv = authserv.strip().split()[0].lower() if authserv.strip() else ""
    results = []
    for m in _AR_METHOD_RE.finditer(";" + rest):
        props = {k.lower(): p.strip('"') for k, p in _AR_PROP_RE.findall(m.group(3))}
        results.append({"method": m.group(1).lower(),
                        "result": m.group(2).lower(), "props": props})
    return {"authserv_id": authserv, "results": results}


# ------------------------------------------------------------- Received

_RCV_FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
_RCV_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_IP_IN_BRACKETS = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")


def parse_received(value):
    v = value.replace("\r", " ").replace("\n", " ")
    head, _, date_part = v.rpartition(";")
    if not head:
        head, date_part = v, ""
    fm = _RCV_FROM_RE.search(head)
    bm = _RCV_BY_RE.search(head)
    # RFC 5321 4.4: "from <HELO> (<TCP-info>) by ...". The address in the
    # parenthesised TCP-info is what the receiver saw on the socket; a
    # bracketed literal outside the parentheses is the HELO the sender chose.
    peer, other = [], []
    bpos = bm.start() if bm else len(head)
    depth = 0
    seg_start = 0
    for i, ch in enumerate(head[:bpos] + " "):
        if ch == "(" or ch == ")" or i == bpos:
            seg = head[seg_start:i]
            for ip in _IP_IN_BRACKETS.findall(seg):
                if is_ip(ip):
                    (peer if depth > 0 else other).append(ip)
            seg_start = i + 1
            depth = max(0, depth + (1 if ch == "(" else -1 if ch == ")" else 0))
    tail = [ip for ip in _IP_IN_BRACKETS.findall(head[bpos:]) if is_ip(ip)]
    helo_ip = other[0] if other else None
    ips = peer + other + tail
    ts = None
    if date_part.strip():
        try:
            dt = email.utils.parsedate_to_datetime(date_part.strip())
            if dt is not None and dt.tzinfo is not None:
                ts = dt.timestamp()
        except (TypeError, ValueError, IndexError):
            ts = None
    return {"from": (fm.group(1).lower() if fm else ""),
            "by": (bm.group(1).lower().rstrip(".") if bm else ""),
            "ips": ips, "peer_ips": peer, "helo_ip": helo_ip, "ts": ts}


_DOC_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def ip_class(ip, allow_doc=False):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if any(a in n for n in _DOC_NETS if n.version == a.version):
        return "public" if allow_doc else "documentation"
    if a.is_loopback:
        return "loopback"
    if a.is_private:
        return "private"
    if a.is_link_local:
        return "link_local"
    if a.is_reserved or a.is_multicast or a.is_unspecified:
        return "reserved"
    return "public"


# ------------------------------------------------------------------ URLs

_URL_TEXT_RE = re.compile(r"""(?i)\b(?:https?|ftp)\s*:\s*[\\/]{1,3}[^\s<>"'`]+""")
_WWW_RE = re.compile(r"(?i)(?<![\w./@-])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>\"']*")
_HREF_RE = re.compile(r"""(?is)<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a\s*>""")
_ATTR_URL_RE = re.compile(r"""(?is)\b(?:src|action|formaction|data)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_TAG_RE = re.compile(r"(?s)<[^>]+>")


def normalize_url(u):
    """Browser-like normalization relevant to host extraction."""
    u = html.unescape(u).strip().strip("\"'<>")
    u = re.sub(r"[\t\r\n]", "", u)
    m = re.match(r"(?i)^\s*([a-z][a-z0-9+.-]*)\s*:\s*(.*)$", u)
    if not m:
        return u
    scheme, rest = m.group(1).lower(), m.group(2)
    if scheme in ("http", "https", "ftp"):
        rest = rest.replace("\\", "/")
        rest = "//" + rest.lstrip("/")
    return scheme + ":" + rest


def url_host(u):
    """Host as a browser would resolve it. Returns (host, userinfo)."""
    nu = normalize_url(u)
    try:
        sp = urllib.parse.urlsplit(nu)
    except ValueError:
        return "", ""
    netloc = sp.netloc
    userinfo = ""
    if "@" in netloc:
        userinfo, _, netloc = netloc.rpartition("@")
    host = netloc
    if host.startswith("["):
        host = host[1:host.find("]")] if "]" in host else host[1:]
    else:
        host = host.split(":", 1)[0]
    host = host.strip().strip(".").lower()
    # decimal / hex / octal integer IPv4 forms (http://3232235777/)
    if re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host):
        try:
            host = str(ipaddress.IPv4Address(int(host, 0)))
        except (ValueError, ipaddress.AddressValueError):
            pass
    return norm_domain(host), userinfo


def extract_urls(text_parts, html_parts):
    """Return list of {url, source, anchor_text}. Deduplicated by url+source."""
    seen = set()
    out = []

    def add(url, source, anchor=None):
        url = url.strip()
        if not url:
            return
        key = (url, source, anchor)
        if key in seen:
            return
        seen.add(key)
        out.append({"url": url[:2048], "source": source, "anchor_text": anchor})

    for t in text_parts:
        t = t[:MAX_TEXT_SCAN]
        for m in _URL_TEXT_RE.finditer(t):
            add(m.group(0).rstrip(".,);]>"), "text")
        for m in _WWW_RE.finditer(t):
            add("http://" + m.group(0).rstrip(".,);]>"), "text")
    for h in html_parts:
        h = h[:MAX_TEXT_SCAN]
        for m in _HREF_RE.finditer(h):
            href = m.group(1) or m.group(2) or m.group(3) or ""
            anchor = html.unescape(_TAG_RE.sub(" ", m.group(4) or ""))
            anchor = re.sub(r"\s+", " ", anchor).strip()[:300]
            add(href, "href", anchor)
        for m in _ATTR_URL_RE.finditer(h):
            v = m.group(1) or m.group(2) or m.group(3) or ""
            if re.match(r"(?i)\s*(https?|ftp|javascript|data|vbscript)\s*:", v):
                add(v, "attr")
        plain = html.unescape(_TAG_RE.sub(" ", h))
        for m in _URL_TEXT_RE.finditer(plain):
            add(m.group(0).rstrip(".,);]>"), "html_text")
    return out


def _anchor_domains(anchor):
    if not anchor:
        return []
    doms = []
    for m in re.finditer(r"(?i)(?:https?\s*:\s*[\\/]{1,3})?((?:[a-z0-9-]+\.)+[a-z]{2,})", anchor):
        doms.append(norm_domain(m.group(1)))
    return doms


# ------------------------------------------------------------ lookalikes

_CONFUSABLE = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "|": "l",
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0456": "i", "\u0455": "s",
    "\u0501": "d", "\u04bb": "h", "\u0131": "i", "\u0251": "a",
})


def _skeleton(label):
    try:
        if label.startswith("xn--"):
            label = label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        pass
    s = label.lower().translate(_CONFUSABLE)
    for a, b in (("rn", "m"), ("vv", "w"), ("cl", "d"), ("i", "l")):
        s = s.replace(a, b)
    return s.replace("-", "")


def _lev1(a, b):
    """True if edit distance(a, b) <= 1."""
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = j = diff = 0
    while i < len(a) and j < len(b):
        if a[i] != b[j]:
            diff += 1
            if diff > 1:
                return False
            if len(a) == len(b):
                i += 1
        else:
            i += 1
        j += 1
    return diff + (len(b) - j) + (len(a) - i) <= 1


def lookalike_of(domain, protected):
    """Return the protected domain `domain` imitates, or None."""
    org = org_domain(domain)
    if not org or is_ip(org):
        return None
    for p in protected:
        porg = org_domain(p)
        if org == porg:
            return None  # it IS the protected org
    first = org.split(".")[0]
    for p in protected:
        porg = org_domain(p)
        pfirst = porg.split(".")[0]
        if len(pfirst) < 4:
            continue
        if _skeleton(first) == _skeleton(pfirst):
            return porg
        if _lev1(first, pfirst) and len(pfirst) >= 6:
            return porg
        # protected name embedded as a label of another org: example-com.test
        labels = re.split(r"[.-]", domain)
        if pfirst in labels and org != porg:
            return porg
    return None


# ------------------------------------------------------------ MIME walk

def _decode_part(part):
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if payload is None:
        return b"", ""
    charset = part.get_content_charset() or "utf-8"
    for cs in (charset, "utf-8", "cp932", "iso-2022-jp", "latin-1"):
        try:
            return payload, payload.decode(cs)
        except (LookupError, UnicodeDecodeError):
            continue
    return payload, payload.decode("latin-1", "replace")


def walk_mime(msg, cfg):
    parts, texts, htmls, attachments, defects = [], [], [], [], []
    for d in getattr(msg, "defects", []) or []:
        defects.append(type(d).__name__)
    count = 0
    for part in msg.walk():
        count += 1
        if count > 500:
            defects.append("TooManyParts")
            break
        for d in getattr(part, "defects", []) or []:
            defects.append(type(d).__name__)
        ctype = part.get_content_type()
        if part.is_multipart():
            parts.append({"content_type": ctype, "multipart": True})
            continue
        disp = (part.get_content_disposition() or "").lower()
        try:
            fname = part.get_filename()
        except Exception:
            fname = None
        payload, text = _decode_part(part)
        info = {"content_type": ctype, "disposition": disp or None,
                "filename": fname, "size": len(payload),
                "sha256": sha256_hex(payload) if payload else None}
        parts.append(info)
        if fname or disp == "attachment" or ctype in (
                "application/octet-stream", "application/x-msdownload"):
            attachments.append(info)
            if ctype == "text/html" and fname:
                htmls.append(text)
            continue
        if ctype == "text/html":
            htmls.append(text)
        elif ctype.startswith("text/"):
            texts.append(text)
        elif ctype == "message/rfc822":
            pass
    return {"parts": parts, "texts": texts, "htmls": htmls,
            "attachments": attachments, "defects": sorted(set(defects))}


# ------------------------------------------------------------- analysis

class Findings:
    def __init__(self):
        self.items = []

    def add(self, fid, severity, reason, **evidence):
        self.items.append({"id": fid, "severity": severity, "reason": reason,
                           "evidence": evidence})

    def ids(self):
        return {f["id"] for f in self.items}


def _select_trusted_ar(ar_values, received_parsed, cfg):
    """Classify A-R headers into trusted / forged / untrusted.

    Header order in the message is newest-first. A trusted A-R must have a
    trusted authserv-id AND appear above the first Received header that was
    NOT added by our receiving boundary; anything below that line could
    have been written by the sender.
    """
    trusted_ids = {x.lower() for x in cfg["trusted_authserv_ids"]}
    suffixes = [s.lower() for s in cfg["trusted_receiver_suffixes"]]

    def ours(by):
        return any(by == s or by.endswith("." + s) for s in suffixes)

    trusted, forged, untrusted = [], [], []
    for item in sorted(ar_values, key=lambda x: x["position"]):
        parsed = parse_auth_results(item["value"])
        pos = parsed["position"] = item["position"]
        if parsed["authserv_id"] not in trusted_ids:
            untrusted.append(parsed)
            continue
        above = [r for r in received_parsed if r["position"] < pos]
        below_ours = any(r["position"] > pos and ours(r["by"])
                         for r in received_parsed)
        # Every hop above must be ours, and our boundary Received (which
        # records the external connection) must be below it. A header the
        # sender wrote sits under our boundary Received -> no `ours` below.
        # With no Received at all there is no boundary to sit above, so a
        # trusted-looking A-R cannot be told apart from one the sender wrote.
        ok = all(ours(r["by"]) for r in above) and below_ours
        if ok and trusted:
            # Only one header group is ours: a second trusted-id A-R
            # separated from the accepted one by any Received is foreign.
            first = trusted[0]["position"]
            if any(first < r["position"] < pos for r in received_parsed):
                ok = False
        (trusted if ok else forged).append(parsed)
    return trusted, forged, untrusted


def _result(ar_list, method):
    """Worst result for `method` across the (topmost) trusted A-R header."""
    order = ["pass", "none", "neutral", "policy", "softfail",
             "temperror", "permerror", "fail"]
    best = None
    props = {}
    if not ar_list:
        return None, {}
    top = ar_list[0]  # newest trusted header only
    for r in top["results"]:
        if r["method"] != method:
            continue
        res = r["result"] if r["result"] in order else "permerror"
        if best is None or order.index(res) > order.index(best):
            best, props = res, r["props"]
    return best, props


def _parse_dkim_sigs(values):
    sigs = []
    for v in values:
        tags = {}
        for kv in re.sub(r"\s+", "", v).split(";"):
            if "=" in kv:
                k, _, val = kv.partition("=")
                tags[k.lower()] = val
        sigs.append({"d": norm_domain(tags.get("d", "")),
                     "s": tags.get("s", ""), "a": tags.get("a", "")})
    return sigs


def strip_emlx(raw):
    """Apple Mail .emlx = "<byte count>\n" + RFC 822 message + XML plist.
    Return the message bytes; anything else is returned unchanged. (Ported
    from PR #176's load_message, integration decision D-1 option c.)

    Call this ONLY for input that is known to be .emlx (see read_message):
    applied to a plain .eml it would truncate a message whose first line is
    digits (review finding B-2). A count larger than the data is not an
    .emlx wrapper either, so the input is returned unchanged."""
    first, nl, rest = raw.partition(b"\n")
    count = first.strip()
    if nl and count.isdigit() and len(count) <= 10 and int(count) <= len(rest):
        return rest[:int(count)]
    return raw


def is_emlx(name):
    return bool(name) and name.lower().endswith(".emlx")


def read_message(path, limit=None):
    """Bytes of the message in `path`: the .emlx wrapper is removed for
    .emlx files only; every other file is returned exactly as stored."""
    with open(path, "rb") as fh:
        raw = fh.read() if limit is None else fh.read(limit)
    return strip_emlx(raw) if is_emlx(path) else raw


_SRS_RE = re.compile(r"(?i)^srs[01][=+-]")
_CF_ROUTING_RE = re.compile(r"(?i)(^|\.)(cloudflare-email\.net|mx\.cloudflare\.net)$")


def _trusted_hops(received, cfg):
    """The contiguous run of Received headers at the top of the message whose
    `by` host is one of our receiver suffixes (the same rule that finds the
    boundary hop). Everything below the first foreign hop may be written by
    the sender."""
    suffixes = [s.lower() for s in cfg["trusted_receiver_suffixes"]]
    hops = []
    for r in received:
        if any(r["by"] == s or r["by"].endswith("." + s) for s in suffixes):
            hops.append(r)
        else:
            break
    return hops


def forwarding_evidence(received, trusted_ar, all_ar_ids, rp_addr, hv, cfg):
    """Which alias actually received a forwarded message (Cloudflare Email
    Routing). Ported from PR #176. Evidence only.

    `cloudflare_email_routing` is True only when the evidence is TRUSTED: a
    Cloudflare `by` host on one of our own top hops, or a Cloudflare
    authserv-id on a trusted Authentication-Results. A Cloudflare name that
    appears only in headers below our boundary (which the sender could have
    written) is reported in `cloudflare_routing_claimed_untrusted` and never
    changes a score (review finding B-1)."""
    hops = _trusted_hops(received, cfg)
    trusted_hosts = [r["by"] for r in hops if r.get("by")]
    trusted_ids = [a["authserv_id"] for a in trusted_ar]
    trusted_cf = any(_CF_ROUTING_RE.search(h) for h in trusted_hosts + trusted_ids)
    all_hosts = [h for r in received for h in (r.get("from", ""), r.get("by", "")) if h]
    claimed_cf = any(_CF_ROUTING_RE.search(h) for h in all_hosts + list(all_ar_ids))
    fwd_for = " ".join(hv("X-Forwarded-For")).split()
    fwd_to = hv("X-Forwarded-To")
    return {
        "cloudflare_email_routing": trusted_cf,
        "cloudflare_routing_claimed_untrusted": claimed_cf and not trusted_cf,
        "srs_return_path": bool(_SRS_RE.match(rp_addr.rpartition("@")[0])) if rp_addr else False,
        "received_alias": fwd_for[0] if fwd_for else "",
        "forwarded_to": fwd_to[0] if fwd_to else "",
    }


def analyze_bytes(raw, cfg=None, source_name=None):
    """Analyze one message. Returns a report dict (JSON-serializable)."""
    cfg = dict(DEFAULT_CONFIG, **(cfg or {}))
    f = Findings()
    report = {
        "tool": "mail_guard_offline", "version": VERSION,
        "mode": "MONITOR_ONLY", "action_taken": "none",
        "crypto_verified": False,
        "source": source_name, "size": len(raw), "sha256": sha256_hex(raw),
    }
    if len(raw) > MAX_EML_BYTES:
        f.add("oversize", "medium", "message exceeds size cap; not parsed",
              size=len(raw), cap=MAX_EML_BYTES)
        return _finish(report, f, {}, verdict="not_assessed")
    if not raw.strip():
        f.add("empty_message", "medium", "empty input")
        return _finish(report, f, {}, verdict="not_assessed")

    msg = email.message_from_bytes(raw, policy=email.policy.default)

    # --- raw header order (positions) for A-R vs Received comparison
    ordered = []
    for i, (k, v) in enumerate(msg.raw_items()):
        ordered.append((i, k.lower(), str(v)))
    if not any(k in ("from", "to", "subject", "date", "received", "message-id")
               for _, k, _ in ordered):
        f.add("not_an_email", "medium",
              "no RFC 5322 header fields found; input may not be an .eml")
        return _finish(report, f, {}, verdict="not_assessed")
    received_raw = [(i, v) for i, k, v in ordered if k == "received"]
    ar_raw = [{"position": i, "value": v} for i, k, v in ordered
              if k == "authentication-results"]
    received = []
    for pos, v in received_raw:
        p = parse_received(v)
        p["position"] = pos
        received.append(p)

    # --- headers
    def hv(name):
        return header_values(msg, name)

    from_vals = hv("From")
    from_addrs = parse_addresses(from_vals)
    from_addr = from_addrs[0][1] if from_addrs else ""
    from_name = from_addrs[0][0] if from_addrs else ""
    from_dom = addr_domain(from_addr)
    rp_addrs = parse_addresses(hv("Return-Path"))
    rp_dom = addr_domain(rp_addrs[0][1]) if rp_addrs else ""
    reply_addrs = parse_addresses(hv("Reply-To"))
    sender_addrs = parse_addresses(hv("Sender"))
    subject = hv("Subject")[0] if hv("Subject") else ""
    msgid = hv("Message-ID")[0] if hv("Message-ID") else ""
    date_v = hv("Date")[0] if hv("Date") else ""

    headers_summary = {
        "from": from_addr, "from_display": from_name, "from_domain": from_dom,
        "return_path_domain": rp_dom,
        "reply_to": [a for _, a in reply_addrs],
        "sender": [a for _, a in sender_addrs],
        "subject": subject[:300], "message_id": msgid[:300], "date": date_v,
        "received_hops": len(received),
    }

    if len(from_vals) != 1 or len([a for a in from_addrs if a[1]]) != 1:
        f.add("from_header_count", "high",
              "From must contain exactly one mailbox (DMARC evaluates a "
              "single author domain)", from_headers=len(from_vals),
              mailboxes=len(from_addrs))
    if not from_dom:
        f.add("from_missing_domain", "high", "From has no parsable domain",
              from_raw=from_vals[:2])

    # display-name spoofing: display name contains an address/domain that
    # is not the actual From domain.
    if from_name:
        for d in _anchor_domains(from_name):
            if from_dom and org_domain(d) != org_domain(from_dom):
                f.add("display_name_spoof", "high",
                      "display name shows a different domain than the "
                      "actual From address", display=from_name[:200],
                      shown_domain=d, from_domain=from_dom)
                break
        low = from_name.lower()
        for brand, doms in cfg["brands"].items():
            if brand in low and from_dom and not any(
                    relaxed_aligned(from_dom, bd) for bd in doms):
                f.add("display_name_brand", "medium",
                      "display name names a brand whose domain does not "
                      "match From", brand=brand, from_domain=from_dom)
                break

    for _, a in reply_addrs:
        rd = addr_domain(a)
        if rd and from_dom and not relaxed_aligned(rd, from_dom):
            f.add("reply_to_divergent", "medium",
                  "Reply-To goes to a different organization than From",
                  reply_to_domain=rd, from_domain=from_dom)
            break

    if msgid:
        m = re.search(r"@([^>\s]+)>?\s*$", msgid)
        mid_dom = norm_domain(m.group(1)) if m else ""
        if not m:
            f.add("message_id_malformed", "low", "Message-ID has no @domain",
                  message_id=msgid[:200])
    else:
        mid_dom = ""
        f.add("message_id_missing", "low", "no Message-ID header")

    # --- auth results
    trusted, forged, untrusted = _select_trusted_ar(ar_raw, received, cfg)
    spf, spf_p = _result(trusted, "spf")
    dkim, dkim_p = _result(trusted, "dkim")
    dmarc, dmarc_p = _result(trusted, "dmarc")
    dkim_sigs = _parse_dkim_sigs(hv("DKIM-Signature"))
    auth = {
        "crypto_verified": False,
        "note": "values are copied from a receiver's Authentication-Results "
                "header; this tool did not verify any signature or SPF record",
        "trusted_header_found": bool(trusted),
        "trusted_authserv_id": trusted[0]["authserv_id"] if trusted else None,
        "spf": spf, "dkim": dkim, "dmarc": dmarc,
        "spf_mailfrom": spf_p.get("smtp.mailfrom") or None,
        "dkim_header_d": dkim_p.get("header.d") or dkim_p.get("header.i") or None,
        "dmarc_header_from": dmarc_p.get("header.from") or None,
        "dkim_signatures": dkim_sigs,
        "untrusted_ar_ignored": [u["authserv_id"] for u in untrusted],
        "forged_ar_rejected": [x["authserv_id"] for x in forged],
    }
    if forged:
        f.add("forged_auth_results", "critical",
              "Authentication-Results with our trusted authserv-id appears "
              "below a Received header our MX did not write -- it was "
              "inserted before our boundary (sender-forged)",
              authserv_ids=auth["forged_ar_rejected"])
    if untrusted:
        f.add("untrusted_auth_results_ignored", "info",
              "Authentication-Results from untrusted authserv-id ignored",
              authserv_ids=auth["untrusted_ar_ignored"])
    if not trusted:
        f.add("no_trusted_auth_results", "medium",
              "no trusted Authentication-Results; SPF/DKIM/DMARC unknown "
              "(this tool cannot verify them itself)")
    else:
        if dmarc == "fail":
            f.add("dmarc_fail", "high", "receiver reported DMARC fail",
                  header_from=auth["dmarc_header_from"], from_domain=from_dom)
        elif dmarc in (None, "none"):
            f.add("dmarc_not_pass", "low", "no DMARC pass reported",
                  dmarc=dmarc)
        if spf in ("fail", "softfail"):
            f.add("spf_" + spf, "medium" if spf == "softfail" else "high",
                  "receiver reported SPF " + spf,
                  mailfrom=auth["spf_mailfrom"])
        if dkim == "fail":
            f.add("dkim_fail", "medium", "receiver reported DKIM fail",
                  header_d=auth["dkim_header_d"])
        if auth["dmarc_header_from"] and from_dom and \
                not relaxed_aligned(auth["dmarc_header_from"], from_dom):
            f.add("dmarc_header_from_mismatch", "high",
                  "A-R header.from differs from the visible From domain",
                  ar_header_from=auth["dmarc_header_from"], from_domain=from_dom)

    # --- alignment (our own computation from header values)
    spf_dom = norm_domain(addr_domain(auth["spf_mailfrom"] or "") or
                          (auth["spf_mailfrom"] or "")) or rp_dom
    dkim_doms = [s["d"] for s in dkim_sigs if s["d"]]
    if auth["dkim_header_d"]:
        dkim_doms = [norm_domain(auth["dkim_header_d"].split("@")[-1])] + dkim_doms
    align = {
        "from_domain": from_dom, "return_path_domain": rp_dom or None,
        "spf_domain": spf_dom or None,
        "dkim_domains": sorted(set(dkim_doms)),
        "spf_aligned": relaxed_aligned(spf_dom, from_dom) if spf_dom and from_dom else None,
        "dkim_aligned": any(relaxed_aligned(d, from_dom) for d in dkim_doms) if dkim_doms and from_dom else None,
        "spf_aligned_and_pass": None, "dkim_aligned_and_pass": None,
    }
    if trusted:
        align["spf_aligned_and_pass"] = bool(align["spf_aligned"]) and spf == "pass"
        hd = auth["dkim_header_d"]
        align["dkim_aligned_and_pass"] = bool(hd) and dkim == "pass" and \
            relaxed_aligned(hd.split("@")[-1], from_dom)
        if dmarc == "pass" and not (align["spf_aligned_and_pass"] or
                                    align["dkim_aligned_and_pass"]):
            f.add("dmarc_pass_without_alignment", "medium",
                  "receiver says DMARC pass but neither SPF nor DKIM is "
                  "aligned+pass in the same header (inconsistent report)",
                  spf=spf, dkim=dkim, alignment=align)
    forwarding = forwarding_evidence(received, trusted,
                                     [parse_auth_results(x["value"])["authserv_id"] for x in ar_raw],
                                     rp_addrs[0][1] if rp_addrs else "", hv, cfg)
    if rp_dom and from_dom and not relaxed_aligned(rp_dom, from_dom):
        if forwarding["srs_return_path"] and forwarding["cloudflare_email_routing"]:
            # A forwarder rewrote the envelope sender (SRS). The mismatch is
            # the forwarder's doing, so it is recorded but not scored.
            f.add("return_path_srs_forwarded", "info",
                  "Return-Path is an SRS rewrite by the forwarder; envelope "
                  "alignment with From cannot be judged",
                  return_path_domain=rp_dom, from_domain=from_dom)
        else:
            sev = "low" if align.get("dkim_aligned_and_pass") else "medium"
            f.add("return_path_misaligned", sev,
                  "Return-Path (envelope) organization differs from From",
                  return_path_domain=rp_dom, from_domain=from_dom)
    if dkim_sigs and from_dom and not any(relaxed_aligned(s["d"], from_dom)
                                          for s in dkim_sigs if s["d"]):
        f.add("dkim_d_misaligned", "low",
              "no DKIM-Signature d= aligned with From (third-party signer)",
              dkim_d=[s["d"] for s in dkim_sigs], from_domain=from_dom)
    if not dkim_sigs:
        f.add("dkim_signature_absent", "low", "no DKIM-Signature header")
    for s in dkim_sigs:
        if s["a"].lower() == "rsa-sha1":
            f.add("dkim_weak_algorithm", "low", "DKIM uses rsa-sha1", d=s["d"])

    # --- received path
    path = []
    for r in received:
        path.append({"from": r["from"][:200], "by": r["by"][:200],
                     "ips": r["ips"][:4], "peer_ips": r.get("peer_ips", [])[:4],
                     "ip_class": [ip_class(i, cfg["allow_documentation_ips"]) for i in r["ips"][:4]],
                     "ts": r["ts"]})
    if not received:
        f.add("no_received", "medium",
              "no Received headers (not delivered through SMTP, or stripped)")
    if len(received) > cfg["max_received_hops"]:
        f.add("too_many_hops", "medium", "Received chain unusually long",
              hops=len(received))
    # Origin = bottom-most (oldest) external hop.
    origin_ip = None
    for r in reversed(received):
        pub = [i for i in r["ips"] if ip_class(i, cfg["allow_documentation_ips"]) == "public"]
        if pub:
            origin_ip = pub[0]
            break
    # boundary hop = topmost Received NOT written by our receiver suffixes?
    # The first hop our MX accepted from: the first Received with a by in
    # trusted suffixes, reading from the top; its connecting IP is the
    # last untrusted relay -> must be public.
    suffixes = [s.lower() for s in cfg["trusted_receiver_suffixes"]]
    boundary = None
    for r in received:
        if any(r["by"] == s or r["by"].endswith("." + s) for s in suffixes):
            boundary = r
        else:
            break
    if boundary is not None and boundary["ips"]:
        cls = ip_class(boundary["ips"][0], cfg["allow_documentation_ips"])
        if cls != "public":
            f.add("boundary_ip_not_public", "high",
                  "the host that handed mail to our MX has a non-public IP "
                  "(header forgery or misconfigured relay)",
                  ip=boundary["ips"][0], ip_class=cls)
    for r in received:
        h = r["from"]
        if h and is_ip(h.strip("[]")) and r is received[-1]:
            f.add("helo_is_ip_literal", "low",
                  "originating HELO/EHLO is a bare IP literal", helo=h)
    # time ordering: newer headers on top should have ts >= below
    skew = cfg["clock_skew_seconds"]
    tss = [r["ts"] for r in received if r["ts"] is not None]
    for newer, older in zip(tss, tss[1:]):
        if older - newer > skew:
            f.add("received_time_reversal", "medium",
                  "a lower (older) Received hop is dated after a newer one",
                  newer_ts=newer, older_ts=older)
            break
    date_ts = None
    if date_v:
        try:
            dt = email.utils.parsedate_to_datetime(date_v)
            if dt is not None and dt.tzinfo is not None:
                date_ts = dt.timestamp()
        except (TypeError, ValueError, IndexError):
            f.add("date_unparsable", "low", "Date header unparsable",
                  date=date_v[:100])
    if date_ts is not None and tss:
        top = max(tss)
        if date_ts - top > 86400:
            f.add("date_in_future", "medium",
                  "Date header is >24h after the newest Received hop",
                  date=date_v)
        elif top - date_ts > 7 * 86400:
            f.add("date_far_past", "low",
                  "Date header is >7 days before delivery", date=date_v)
    xoip = hv("X-Originating-IP")
    if xoip:
        headers_summary["x_originating_ip"] = xoip[0][:64]

    # --- MIME + attachments
    mime = walk_mime(msg, cfg)
    if mime["defects"]:
        f.add("mime_defects", "low", "MIME parser reported defects",
              defects=mime["defects"][:20])
    dang = set(cfg["dangerous_ext"])
    arch = set(cfg["archive_ext"])
    for a in mime["attachments"]:
        name = (a["filename"] or "").strip()
        lname = name.lower().rstrip(". ")
        exts = lname.split(".")[1:] if "." in lname else []
        ext = exts[-1] if exts else ""
        if "‮" in name:
            f.add("attachment_rtlo", "critical",
                  "attachment name uses right-to-left override to hide its "
                  "extension", filename=name, sha256=a["sha256"])
        if ext in dang:
            f.add("attachment_dangerous", "high",
                  "attachment type can execute code or render a phishing page",
                  filename=name, content_type=a["content_type"],
                  sha256=a["sha256"])
        if len(exts) >= 2 and ext in dang and exts[-2] in (
                "pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"):
            f.add("attachment_double_extension", "critical",
                  "attachment disguises an executable with a document "
                  "extension", filename=name)
        if ext in arch:
            f.add("attachment_archive", "low",
                  "archive attachment (contents not inspected)",
                  filename=name, sha256=a["sha256"])

    # --- URLs
    urls = extract_urls(mime["texts"], mime["htmls"])
    url_reports = []
    from_org = org_domain(from_dom)
    seen_url_flags = set()

    def uflag(fid, sev, reason, **ev):
        key = (fid, ev.get("host"), ev.get("url"))
        if key in seen_url_flags:
            return
        seen_url_flags.add(key)
        f.add(fid, sev, reason, **ev)

    for u in urls[:500]:
        raw_url = u["url"]
        scheme_m = re.match(r"(?i)\s*([a-z][a-z0-9+.-]*)\s*:", html.unescape(raw_url))
        scheme = scheme_m.group(1).lower() if scheme_m else ""
        host, userinfo = url_host(raw_url) if scheme in ("http", "https", "ftp") else ("", "")
        rep = {"url": raw_url[:500], "source": u["source"], "scheme": scheme,
               "host": host, "org": org_domain(host) if host else ""}
        url_reports.append(rep)
        if scheme in ("javascript", "vbscript", "data") and u["source"] in ("href", "attr"):
            uflag("url_script_scheme", "high",
                  "link uses a script/data scheme", url=raw_url[:200])
            continue
        if not host:
            continue
        if "\\" in raw_url.split("?")[0] or re.match(r"(?i)\s*https?:/[^/]", raw_url):
            uflag("url_obfuscated_slashes", "medium",
                  "URL uses backslashes or a single slash that browsers "
                  "normalize (filter evasion)", url=raw_url[:200], host=host)
        if userinfo:
            uflag("url_userinfo", "high",
                  "URL contains user@host -- text before @ is not the "
                  "destination", url=raw_url[:200], host=host,
                  shown_as=userinfo[:100])
        if is_ip(host):
            uflag("url_ip_literal", "high", "link points to a raw IP address",
                  host=host)
        if any(lbl.startswith("xn--") for lbl in host.split(".")):
            uflag("url_punycode", "medium",
                  "internationalized (punycode) host; check for lookalike",
                  host=host)
        if host in cfg["shorteners"] or org_domain(host) in cfg["shorteners"]:
            uflag("url_shortener", "medium",
                  "URL shortener hides the destination", host=host)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in cfg["suspicious_tlds"]:
            uflag("url_suspicious_tld", "low", "high-abuse TLD", host=host)
        labels = re.split(r"[.-]", host)
        for brand, bdoms in cfg["brands"].items():
            if brand in labels and not any(relaxed_aligned(host, bd) for bd in bdoms):
                uflag("url_brand_impersonation", "high",
                      "brand name inside a host that the brand does not own",
                      host=host, brand=brand)
                break
        if u["source"] == "href" and u["anchor_text"]:
            for d in _anchor_domains(u["anchor_text"]):
                if org_domain(d) != org_domain(host):
                    uflag("url_anchor_mismatch", "high",
                          "visible link text shows a different domain than "
                          "the real destination", shown=d, host=host)
                    break
        if from_org and host and org_domain(host) != from_org:
            rep["offsite"] = True
    offsite = sorted({r["org"] for r in url_reports if r.get("offsite")})

    # lookalike of a protected domain (From, Reply-To, Return-Path, links)
    protected = [norm_domain(d) for d in cfg["protected_domains"]]
    if protected:
        cands = [("from", from_dom), ("return_path", rp_dom)]
        cands += [("reply_to", addr_domain(a)) for _, a in reply_addrs]
        cands += [("url", r["host"]) for r in url_reports if r.get("host")]
        done = set()
        for where, d in cands:
            if not d or (where, d) in done:
                continue
            done.add((where, d))
            target = lookalike_of(d, protected)
            if target:
                f.add("lookalike_domain", "high",
                      "domain imitates a protected domain", where=where,
                      domain=d, imitates=target)

    # credential-lure wording (only escalates when combined with URL risk)
    body_text = " ".join(mime["texts"] + [_TAG_RE.sub(" ", h) for h in mime["htmls"]])[:MAX_TEXT_SCAN]
    lure_terms = ["verify your account", "account suspended", "unusual sign-in",
                  "confirm your password", "update your payment",
                  "アカウントを確認", "アカウントが停止", "本人確認",
                  "パスワードを確認", "支払い情報を更新", "ロックされ",
                  "異常なログイン", "不正なアクセス"]
    hit = [t for t in lure_terms if t in body_text.lower() or t in body_text]
    url_risk = f.ids() & {"url_userinfo", "url_ip_literal", "url_anchor_mismatch",
                          "url_brand_impersonation", "url_shortener",
                          "url_punycode", "url_obfuscated_slashes"}
    auth_risk = f.ids() & {"dmarc_fail", "forged_auth_results",
                           "display_name_spoof", "dmarc_header_from_mismatch"}
    if hit and (url_risk or auth_risk):
        f.add("credential_lure_with_risk", "high",
              "credential/payment lure wording combined with link or "
              "sender-authentication risk", terms=hit[:5])
    elif hit:
        f.add("credential_lure_wording", "info",
              "credential/payment wording (normal in legitimate security "
              "notices; informational only)", terms=hit[:5])

    # BEC: money-movement request + a sender-identity risk signal
    bec_terms = ["wire transfer", "bank transfer", "gift card", "change of bank",
                 "new bank account", "urgent payment", "振込", "送金",
                 "口座変更", "ギフトカード", "至急"]
    bec_hit = [t for t in bec_terms if t in body_text.lower() or t in body_text
               or t in subject or t in subject.lower()]
    sender_risk = f.ids() & {"reply_to_divergent", "display_name_spoof",
                             "dmarc_fail", "lookalike_domain",
                             "dmarc_header_from_mismatch", "from_header_count"}
    if bec_hit and sender_risk:
        f.add("bec_payment_request", "high",
              "payment/transfer request combined with a sender-identity "
              "risk (BEC pattern)", terms=bec_hit[:5],
              signals=sorted(sender_risk))

    details = {"headers": headers_summary, "auth": auth, "alignment": align,
               "received_path": path, "origin_ip": origin_ip,
               "forwarding": forwarding,
               "mime": {"parts": mime["parts"][:50],
                        "attachments": mime["attachments"][:50],
                        "defects": mime["defects"]},
               "urls": url_reports[:100], "url_count": len(url_reports),
               "offsite_url_orgs": offsite[:50]}
    return _finish(report, f, details)


def _finish(report, f, details, verdict=None):
    sev = "info"
    score = 0
    for it in f.items:
        sev = _sev_max(sev, it["severity"])
        score += SEVERITY_SCORE[it["severity"]]
    if verdict:
        pass
    elif sev == "critical" or score >= 16:
        verdict = "likely_malicious"
    elif sev == "high" or score >= 6:
        verdict = "suspicious"
    elif score >= 3:
        verdict = "review"
    else:
        verdict = "no_issue_detected"
    report["severity"] = sev
    report["score"] = score
    report["verdict"] = verdict
    report["findings"] = sorted(f.items, key=lambda x: -SEVERITY_ORDER.index(x["severity"]))
    report["details"] = details
    return report


def analyze_file(path, cfg=None):
    st = os.stat(path)
    if st.st_size > MAX_EML_BYTES:
        rep = analyze_bytes(b"x" * 0, cfg, os.path.basename(path))
        rep["size"] = st.st_size
        rep["findings"] = [{"id": "oversize", "severity": "medium",
                            "reason": "file exceeds size cap; not read",
                            "evidence": {"size": st.st_size}}]
        rep["severity"], rep["verdict"], rep["score"] = "medium", "not_assessed", 3
        return rep
    return analyze_bytes(read_message(path), cfg, os.path.basename(path))


# ------------------------------------------------------------ audit log

_REDACT_KEYS = {"from", "reply_to", "sender", "subject", "message_id"}


def redact_local(addr):
    if not addr or "@" not in addr:
        return addr
    local, _, dom = addr.rpartition("@")
    return "h:" + sha256_hex(local.encode("utf-8", "replace"))[:12] + "@" + dom


_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+=-])([^\s<>()\[\]\\,;:@\"']{1,128})@([A-Za-z0-9.-]+\.[A-Za-z]{2,63})")
_URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}://)([^/?#\s\"'<>]*)([^\s\"'<>]*)")
# keys whose whole value identifies a person or a message -> hashed
_HASH_KEYS = {"subject", "message_id", "x_originating_ip"}
# keys whose whole value is free text written by the sender -> dropped
_DROP_KEYS = {"display", "from_display", "from_raw", "signer_uid", "anchor", "claims",
              "shown", "shown_as"}


def _h(v):
    return "sha256:" + sha256_hex(str(v).encode("utf-8", "replace"))[:16]


def _redact_url(m):
    scheme, authority, rest = m.group(1), m.group(2), m.group(3)
    host = authority.rpartition("@")[2]           # drop userinfo
    return scheme + host + ("/[" + _h(rest) + "]" if rest not in ("", "/") else rest)


def _redact_str(v):
    v = _URL_RE.sub(_redact_url, v)
    def mail(m):
        if v[max(0, m.start() - 2):m.start()] == "h:":   # already redacted
            return m.group(0)
        return redact_local(m.group(0))
    return _EMAIL_RE.sub(mail, v)


def _redact_walk(obj, key=None):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in _HASH_KEYS and v:
                out[k] = _h(v) if not isinstance(v, list) else [_h(x) for x in v]
            elif k in _DROP_KEYS and v:
                out[k] = "[redacted]"
            else:
                out[k] = _redact_walk(v, k)
        return out
    if isinstance(obj, list):
        return [_redact_walk(x, key) for x in obj]
    if isinstance(obj, str):
        return _redact_str(obj)
    return obj


def redact_report(rep):
    """Privacy for real mail: every mailbox local part in any field is hashed,
    URL userinfo is dropped and URL paths/queries (which often carry the
    recipient address or a token) are hashed, subject / Message-ID /
    X-Originating-IP are hashed, and sender-written free text is dropped.
    Domains, hostnames and result values stay readable for triage."""
    r = _redact_walk(json.loads(json.dumps(rep)))
    r["redacted"] = True
    return r


_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd)\s*[=:]\s*\S{6,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b[A-Za-z0-9_-]{40}\b(?=.*cloudflare)", re.IGNORECASE),
]


def scrub_secrets(obj):
    """Recursively redact secret-looking substrings in every string value."""
    if isinstance(obj, str):
        for p in _SECRET_PATTERNS:
            obj = p.sub("[SECRET-REDACTED]", obj)
        return obj
    if isinstance(obj, list):
        return [scrub_secrets(x) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_secrets(v) for k, v in obj.items()}
    return obj


class LegacyAuditLog:
    """READ-ONLY reader for v0.1 logs (mail_guard_monitor's own JSONL chain).

    v0.1 appended without a lock or checkpoint (concurrent writers broke the
    chain, a cut-off tail went unnoticed). New logs are written only through
    auditstore (BOZE chain, decision D-3); this class exists so old logs can
    still be listed and verified via `mgo.py ... --legacy`. It never writes.
    """

    def __init__(self, path):
        self.path = path

    def read(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path, encoding="utf-8") as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def verify(self):
        prev = "0" * 64
        for i, rec in enumerate(self.read(), 1):
            if rec.get("seq") != i or rec.get("prev") != prev:
                return False, i
            h = sha256_hex(json.dumps(
                {k: rec[k] for k in ("seq", "ts", "prev", "report")},
                sort_keys=True, ensure_ascii=False).encode())
            if h != rec.get("hash"):
                return False, i
            prev = h
        return True, None


# --------------------------------------------------------------- report

def render_list(records):
    rows = ["seq  verdict            sev       score  findings  source"]
    for rec in records:
        r = rec["report"]
        rows.append("%-4d %-18s %-9s %5d  %8d  %s" % (
            rec["seq"], r["verdict"], r["severity"], r["score"],
            len(r["findings"]), (r.get("source") or "-")[:60]))
    return "\n".join(rows)


def render_markdown(records, chain_ok=True):
    total = len(records)
    by_verdict, by_finding = {}, {}
    for rec in records:
        r = rec["report"]
        by_verdict[r["verdict"]] = by_verdict.get(r["verdict"], 0) + 1
        for it in r["findings"]:
            by_finding[it["id"]] = by_finding.get(it["id"], 0) + 1
    out = ["# MAIL GUARD monitor report", "",
           "- mode: MONITOR_ONLY (no mail was deleted, moved, quarantined or forwarded)",
           "- SPF/DKIM/DMARC: copied from receiver headers, NOT cryptographically verified",
           "- messages: %d" % total,
           "- audit chain: %s" % ("OK" if chain_ok else "BROKEN"), "",
           "## Verdicts", "", "| verdict | count |", "|---|---|"]
    for v in ("likely_malicious", "suspicious", "review", "no_issue_detected",
              "not_assessed"):
        out.append("| %s | %d |" % (v, by_verdict.get(v, 0)))
    out += ["", "## Findings", "", "| finding | count |", "|---|---|"]
    for k, n in sorted(by_finding.items(), key=lambda x: (-x[1], x[0])):
        out.append("| %s | %d |" % (k, n))
    out += ["", "## Messages", "",
            "| seq | source | verdict | severity | top findings |",
            "|---|---|---|---|---|"]
    for rec in records:
        r = rec["report"]
        top = ", ".join(it["id"] for it in r["findings"]
                        if it["severity"] in ("critical", "high", "medium"))[:200]
        out.append("| %d | %s | %s | %s | %s |" % (
            rec["seq"], (r.get("source") or "-").replace("|", "/"),
            r["verdict"], r["severity"], top or "-"))
    return "\n".join(out) + "\n"
