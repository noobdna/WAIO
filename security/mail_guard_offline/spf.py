"""SPF evaluation (RFC 7208 check_host) against a DNS snapshot.

Supported: all, ip4, ip6, a, mx, include, exists, redirect, exp (ignored),
qualifiers + - ~ ?, macros %{s l o d i h v} with transformers (digits, r,
delimiters), the 10-DNS-lookup limit, the 2-void-lookup limit, and
the 10-name MX/A address limit. `ptr` is treated as no-match (RFC 7208
section 5.5 "SHOULD NOT" be used) and reported.

An SPF pass only means the connecting IP was authorized by the envelope
domain. It says nothing about the visible From (that is DMARC alignment).
"""

import ipaddress
import re

from .dnsdata import DNSTempError


class _PermError(Exception):
    pass


class _TempError(Exception):
    pass


QUAL = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


class SPFEval:
    def __init__(self, resolver, ip, sender, helo):
        self.r = resolver
        self.ip = ipaddress.ip_address(ip)
        self.sender = sender or ("postmaster@" + helo)
        if "@" not in self.sender:
            self.sender = "postmaster@" + self.sender
        self.helo = helo or ""
        self.lookups = 0
        self.voids = 0
        self.notes = []

    # -- dns wrappers counting limits
    def _count(self):
        self.lookups += 1
        if self.lookups > 10:
            raise _PermError("more than 10 DNS-querying terms")

    def _q(self, fn, name, count=True):
        if count:
            self._count()
        try:
            ans = fn(name)
        except DNSTempError:
            raise _TempError(name)
        if not ans:
            self.voids += 1
            if self.voids > 2:
                raise _PermError("more than 2 void lookups")
        return ans

    def _addrs(self, name, cidr4, cidr6):
        out = []
        tables = (self.r.a,) if self.ip.version == 4 else (self.r.aaaa,)
        for fn in tables:
            try:
                ans = fn(name)
            except DNSTempError:
                raise _TempError(name)
            for a in ans:
                try:
                    ip = ipaddress.ip_address(a)
                except ValueError:
                    continue
                pl = cidr4 if ip.version == 4 else cidr6
                out.append(ipaddress.ip_network("%s/%d" % (ip, pl), strict=False))
        return out

    # -- macros
    def expand(self, s, domain):
        local, _, sdom = self.sender.rpartition("@")
        vals = {"s": self.sender, "l": local or "postmaster", "o": sdom,
                "d": domain, "h": self.helo,
                "v": "in-addr" if self.ip.version == 4 else "ip6"}
        if self.ip.version == 4:
            vals["i"] = str(self.ip)
        else:
            vals["i"] = ".".join(self.ip.exploded.replace(":", ""))

        def rep(body):
            mm = re.fullmatch(r"([slodiphcrtv])(\d*)(r?)([.\-+,/_=]*)", body, re.I)
            if not mm:
                raise _PermError("bad macro %%{%s}" % body)
            letter = mm.group(1).lower()
            if letter == "p":
                self.notes.append("macro %p unsupported (treated as 'unknown')")
                val = "unknown"
            elif letter in ("c", "r", "t"):
                raise _PermError("macro %%{%s} only valid in exp" % letter)
            else:
                val = vals[letter]
            delims = mm.group(4) or "."
            parts = re.split("[" + re.escape(delims) + "]", val)
            if mm.group(3):
                parts.reverse()
            if mm.group(2):
                n = int(mm.group(2))
                if n == 0:
                    raise _PermError("macro digit 0")
                parts = parts[-n:]
            return ".".join(parts)

        out, i = "", 0
        while i < len(s):
            c = s[i]
            if c != "%":
                out += c
                i += 1
                continue
            nxt = s[i + 1:i + 2]
            if nxt == "%":
                out += "%"
                i += 2
            elif nxt == "_":
                out += " "
                i += 2
            elif nxt == "-":
                out += "%20"
                i += 2
            elif nxt == "{":
                j = s.find("}", i)
                if j < 0:
                    raise _PermError("unterminated macro")
                out += rep(s[i + 2:j])
                i = j + 1
            else:
                raise _PermError("bad %% escape")
        return out

    # -- record retrieval
    def _record(self, domain):
        try:
            txts = self.r.txt(domain)
        except DNSTempError:
            raise _TempError(domain)
        txts = ["".join(t) if isinstance(t, list) else t for t in txts]
        spf = [t for t in txts if re.match(r"(?i)^v=spf1(\s|$)", t)]
        if not spf:
            return None
        if len(spf) > 1:
            raise _PermError("multiple SPF records for " + domain)
        return spf[0]

    def check_host(self, domain, depth=0):
        if depth > 12:
            raise _PermError("recursion too deep")
        rec = self._record(domain)
        if rec is None:
            return "none"
        terms = rec.split()[1:]
        redirect = None
        seen_mod = set()
        for term in terms:
            m = re.fullmatch(r"(?i)([a-z][a-z0-9_.\-]*)=(.*)", term)
            if m:
                name = m.group(1).lower()
                if name in seen_mod and name in ("redirect", "exp"):
                    raise _PermError("duplicate modifier " + name)
                seen_mod.add(name)
                if name == "redirect":
                    redirect = m.group(2)
                continue
            q = "+"
            if term[0] in QUAL:
                q, term = term[0], term[1:]
            mm = re.fullmatch(r"(?i)(all|ip4|ip6|a|mx|ptr|include|exists)(?::([^/]*))?((?:/\d+)?(?://\d+)?)", term)
            if not mm:
                raise _PermError("unknown mechanism " + term)
            mech = mm.group(1).lower()
            arg = mm.group(2)
            cidr = mm.group(3) or ""
            c4 = re.match(r"/(\d+)", cidr) if not cidr.startswith("//") else None
            c6 = re.search(r"//(\d+)", cidr)
            cidr4 = int(c4.group(1)) if c4 else 32
            cidr6 = int(c6.group(1)) if c6 else 128
            # ip6 uses a single slash for its own prefix ("ip6:2001:db8::/32")
            self._ip6_prefix = int(c4.group(1)) if (mech == "ip6" and c4) else 128
            if mech == "ip6":
                cidr4 = 32
            if cidr4 > 32 or cidr6 > 128 or self._ip6_prefix > 128:
                raise _PermError("bad cidr")
            target = self.expand(arg, domain) if arg else domain
            if self._match(mech, arg, target, cidr4, cidr6, depth, domain):
                return QUAL[q]
        if redirect is not None:
            self._count()
            tgt = self.expand(redirect, domain)
            res = self.check_host(tgt, depth + 1)
            if res == "none":
                raise _PermError("redirect target has no SPF record")
            return res
        return "neutral"

    def _match(self, mech, arg, target, cidr4, cidr6, depth, domain):
        if mech == "all":
            return True
        if mech in ("ip4", "ip6"):
            if not arg or "/" in arg:
                raise _PermError("bad %s:%s" % (mech, arg))
            pl = cidr4 if mech == "ip4" else self._ip6_prefix
            try:
                net = ipaddress.ip_network("%s/%d" % (arg, pl), strict=False)
            except (ValueError, TypeError):
                raise _PermError("bad %s:%s" % (mech, arg))
            if (mech == "ip4") != (net.version == 4):
                raise _PermError("address family mismatch in " + mech)
            return self.ip.version == net.version and self.ip in net
        if mech == "a":
            self._count()
            nets = self._addrs(target, cidr4, cidr6)
            if not nets:
                self.voids += 1
                if self.voids > 2:
                    raise _PermError("more than 2 void lookups")
            return any(self.ip in n for n in nets if n.version == self.ip.version)
        if mech == "mx":
            mxs = self._q(self.r.mx, target)
            if len(mxs) > 10:
                raise _PermError("more than 10 MX names")
            for _, host in sorted(mxs):
                if any(self.ip in n for n in self._addrs(host, cidr4, cidr6)
                       if n.version == self.ip.version):
                    return True
            return False
        if mech == "ptr":
            self._count()
            self.notes.append("ptr mechanism not evaluated (deprecated)")
            return False
        if mech == "include":
            if not arg:
                raise _PermError("include without domain")
            self._count()
            res = self.check_host(target, depth + 1)
            if res == "pass":
                return True
            if res in ("fail", "softfail", "neutral"):
                return False
            if res == "none":
                raise _PermError("include target has no SPF record")
            if res == "temperror":
                raise _TempError(target)
            raise _PermError("include target permerror")
        if mech == "exists":
            if not arg:
                raise _PermError("exists without domain")
            self._count()
            try:
                return bool(self.r.a(target))
            except DNSTempError:
                raise _TempError(target)
        raise _PermError("unknown mechanism")


def evaluate(resolver, ip, mail_from, helo):
    """-> {"result", "domain", "reason", "lookups", "notes", "record"}"""
    sender = mail_from or ""
    domain = sender.rpartition("@")[2] if "@" in sender else (helo or "")
    domain = domain.lower().rstrip(".")
    out = {"domain": domain, "lookups": 0, "notes": [], "record": None}
    if not domain or not ip:
        out.update(result="none", reason="no envelope domain or client IP")
        return out
    try:
        ev = SPFEval(resolver, ip, sender or helo, helo)
    except ValueError:
        out.update(result="permerror", reason="bad client IP")
        return out
    try:
        out["record"] = ev._record(domain)
        res = ev.check_host(domain)
        out.update(result=res, reason="evaluated")
    except _PermError as e:
        out.update(result="permerror", reason=str(e))
    except _TempError as e:
        out.update(result="temperror", reason="DNS temporary error: %s" % e)
    out["lookups"] = ev.lookups
    out["notes"] = ev.notes
    if out.get("record") and re.search(r"(?i)(^|\s)\+?all(\s|$)", out["record"]):
        out["notes"].append("record ends in +all (authorizes every host)")
    return out
