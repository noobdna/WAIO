#!/usr/bin/env python3
"""MAIL GUARD INTELLIGENCE tests (WAIO-MASTER-001 phase 2).

Real crypto: RSA keys are made with the local openssl and Ed25519 keys with
Node (OpenSSL 3.5); a throwaway S/MIME CA is made in a temp dir. The RFC 8463
Appendix A vector is an independent check of DKIM canonicalization and
verification. No network (socket.socket raises); temp dirs only.
"""

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PKG = os.path.join(REPO, "security", "mail_guard_offline")
sys.path.append(os.path.join(REPO, "security"))
from mail_guard_offline import crypto_prims as C  # noqa: E402
from mail_guard_offline import dkim  # noqa: E402
from mail_guard_offline import dmarc  # noqa: E402
from mail_guard_offline import dnswatch  # noqa: E402
from mail_guard_offline import intel  # noqa: E402
from mail_guard_offline import pkiutil  # noqa: E402
from mail_guard_offline import sigparts  # noqa: E402
from mail_guard_offline import spf  # noqa: E402
from mail_guard_offline import transport  # noqa: E402
from mail_guard_offline.dnsdata import StaticResolver  # noqa: E402

_real_socket = socket.socket


class _NoNet(socket.socket):
    def __init__(self, family=-1, *a, **k):
        if family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError("network access attempted")
        super().__init__(family, *a, **k)


socket.socket = _NoNet
OPENSSL = pkiutil.OPENSSL
NODE = shutil.which("node")
CFG = {"allow_documentation_ips": True, "protected_domains": ["example.com"]}
T = tempfile.mkdtemp(prefix="mgm-intel-")


def sh(args, data=None):
    p = subprocess.run(args, input=data, capture_output=True, cwd=T)
    if p.returncode != 0:
        raise RuntimeError("%s: %s" % (args[:3], p.stderr.decode()[:300]))
    return p.stdout


def rb(p):
    with open(p, "rb") as fh:
        return fh.read()


# ---------------------------------------------------------------- keys
sh([OPENSSL, "genrsa", "-out", "rsa.pem", "2048"])
RSA_PUB = base64.b64encode(sh([OPENSSL, "rsa", "-in", "rsa.pem", "-pubout", "-outform", "DER"])).decode()
sh([OPENSSL, "genrsa", "-out", "rsa1024.pem", "1024"])
RSA1024_PUB = base64.b64encode(sh([OPENSSL, "rsa", "-in", "rsa1024.pem", "-pubout", "-outform", "DER"])).decode()
ED_PUB = None
if NODE:
    out = sh([NODE, "-e", """
const c=require('crypto');const {publicKey,privateKey}=c.generateKeyPairSync('ed25519');
require('fs').writeFileSync('ed.pem',privateKey.export({type:'pkcs8',format:'pem'}));
process.stdout.write(publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64'));"""])
    ED_PUB = out.decode()


def sign_bytes(alg, data, key="rsa.pem"):
    if alg == "rsa-sha256":
        return sh([OPENSSL, "dgst", "-sha256", "-sign", key], data)
    if alg == "rsa-sha1":
        return sh([OPENSSL, "dgst", "-sha1", "-sign", key], data)
    if alg == "ed25519-sha256":
        return sh([NODE, "-e", """
const c=require('crypto');const fs=require('fs');const d=fs.readFileSync(0);
const k=c.createPrivateKey(fs.readFileSync('ed.pem'));
process.stdout.write(c.sign(null,c.createHash('sha256').update(d).digest(),k));"""], data)
    raise ValueError(alg)


def dkim_sign(headers, body, d="example.com", s="sel", alg="rsa-sha256", h=("from", "to", "subject", "date"),
              c="relaxed/relaxed", l=None, x=None, key="rsa.pem"):
    """Test-only signer. Returns the DKIM-Signature header line (no CRLF)."""
    hc, bc = c.split("/")
    cb = dkim.canon_body(dkim.to_crlf(body), bc)
    if l is not None:
        cb = cb[:l]
    bh = base64.b64encode(hashlib.sha256(cb).digest()).decode()
    tags = "v=1; a=%s; c=%s; d=%s; s=%s; t=%d; h=%s;%s%s bh=%s; b=" % (
        alg, c, d, s, int(time.time()), ":".join(h),
        (" l=%d;" % l) if l is not None else "", (" x=%d;" % x) if x else "", bh)
    sig_field = ("DKIM-Signature: " + tags + "\r\n").encode()
    fields = [(ln + "\r\n").encode() for ln in headers]
    pool = {}
    for fl in fields:
        pool.setdefault(dkim.field_name(fl).decode(), []).append(fl)
    data = b""
    for name in h:
        if pool.get(name):
            data += dkim.canon_header(pool[name].pop(), hc)
    cs = dkim.canon_header(sig_field, hc)
    data += cs.rstrip(b"\r\n") if hc == "relaxed" else cs[:-2]
    sig = sign_bytes(alg, data, key)  # ed25519 path hashes once (RFC 8463)
    return "DKIM-Signature: " + tags + base64.b64encode(sig).decode()


MX = "mx.cloudflare.net"


def rcv(ip, helo="mail.example.com", extra="with ESMTPS (version=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384)"):
    return "Received: from %s (%s [%s]) by %s %s id 1; Thu, 03 Dec 2026 01:00:05 +0000" % (helo, helo, ip, MX, extra)


def build(headers_signed, body, sig=None, top=()):
    lines = list(top) + ([sig] if sig else []) + list(headers_signed)
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


BASE_H = ["From: Example <news@example.com>", "To: user@example.org", "Subject: Monthly update",
          "Date: Thu, 03 Dec 2026 10:00:00 +0900", "Message-ID: <i1@example.com>",
          "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"]
BODY = b"Hello,\r\nYour statement is ready at https://www.example.com/statement\r\n"

DNS = {
    "txt": {
        "example.com": ["v=spf1 ip4:192.0.2.0/24 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "sel._domainkey.example.com": ["v=DKIM1; k=rsa; p=" + RSA_PUB],
        "weak._domainkey.example.com": ["v=DKIM1; k=rsa; p=" + RSA1024_PUB],
        "ed._domainkey.example.com": ["v=DKIM1; k=ed25519; p=" + (ED_PUB or "")],
        "revoked._domainkey.example.com": ["v=DKIM1; k=rsa; p="],
        "sel._domainkey.attacker.test": ["v=DKIM1; k=rsa; p=" + RSA_PUB],
        "attacker.test": ["v=spf1 ip4:198.51.100.0/24 -all"],
        "_dmarc.attacker.test": ["v=DMARC1; p=reject"],
        "bank.example": ["v=spf1 -all"],
        "_dmarc.bank.example": ["v=DMARC1; p=reject; sp=quarantine"],
    },
    "fail": ["tmp._domainkey.example.com"],
    "_meta": {"source": "synthetic test snapshot"},
}
R = StaticResolver(DNS)


def run(raw, envelope=None, cfg=CFG, resolver=R):
    return intel.analyze(raw, cfg, resolver, envelope)


def ids(r):
    return {f["id"] for f in r["findings"]}


# ------------------------------------------------------------ RFC vector
class TestRFC8463(unittest.TestCase):
    def setUp(self):
        v = os.path.join(HERE, "vectors")
        self.raw = rb(os.path.join(v, "rfc8463-A3.eml"))
        with open(os.path.join(v, "rfc8463-dns.json")) as fh:
            self.r = StaticResolver(json.load(fh))

    def test_both_signatures_verify(self):
        res = dkim.verify_all(self.raw, self.r)
        self.assertEqual([(x["a"], x["result"]) for x in res],
                         [("ed25519-sha256", "pass"), ("rsa-sha256", "pass")])
        self.assertIn("weak_rsa_key", res[1]["flags"])  # 1024-bit example key

    def test_crlf_input_same_result(self):
        res = dkim.verify_all(self.raw.replace(b"\n", b"\r\n"), self.r)
        self.assertEqual([x["result"] for x in res], ["pass", "pass"])

    def test_tamper(self):
        for old, new in ((b"hungry", b"Hungry"), (b"Is dinner", b"Is lunch"), (b"Joe.", b"Jo.")):
            res = dkim.verify_all(self.raw.replace(old, new), self.r)
            self.assertEqual([x["result"] for x in res], ["fail", "fail"], old)

    def test_relaxed_whitespace_tolerated(self):
        res = dkim.verify_all(self.raw.replace(b"We lost the game.", b"We lost   the game.  "), self.r)
        self.assertEqual([x["result"] for x in res], ["pass", "pass"])


class TestPrims(unittest.TestCase):
    def test_ed25519_rfc8032(self):
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bac"
                            "c61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(C.ed25519_verify(pk, b"", sig))
        self.assertFalse(C.ed25519_verify(pk, b"a", sig))
        # non-canonical S (S + L) must be rejected
        s = int.from_bytes(sig[32:], "little") + C._L
        self.assertFalse(C.ed25519_verify(pk, b"", sig[:32] + s.to_bytes(32, "little")))

    def test_rsa_openssl_cross(self):
        n, e = C.parse_rsa_public_key(base64.b64decode(RSA_PUB))
        sig = sign_bytes("rsa-sha256", b"abc")
        self.assertTrue(C.rsa_pkcs1v15_verify(n, e, sig, b"abc"))
        self.assertFalse(C.rsa_pkcs1v15_verify(n, e, sig, b"abd"))
        self.assertFalse(C.rsa_pkcs1v15_verify(n, e, sig[:-1], b"abc"))
        self.assertFalse(C.rsa_pkcs1v15_verify(n, e, b"\x00" * len(sig), b"abc"))

    def test_der_garbage(self):
        for g in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x02\x01\x01"):
            with self.assertRaises(C.DERError):
                C.parse_rsa_public_key(g)


# ------------------------------------------------------------------ DKIM
class TestDKIM(unittest.TestCase):
    def mk(self, **kw):
        h = list(BASE_H)
        return build(h, BODY, dkim_sign(h, BODY, **kw), [rcv("192.0.2.10")])

    def res(self, raw):
        return dkim.verify_all(raw, R)

    def test_rsa_pass_relaxed_and_simple(self):
        for c in ("relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"):
            self.assertEqual(self.res(self.mk(c=c))[0]["result"], "pass", c)

    def test_ed25519_pass(self):
        self.assertTrue(NODE, "node is required for the Ed25519 signing cross-check")
        r = self.res(self.mk(alg="ed25519-sha256", s="ed"))[0]
        self.assertEqual((r["result"], r["a"]), ("pass", "ed25519-sha256"))

    def test_body_tamper(self):
        raw = self.mk().replace(b"statement is", b"statement IS")
        self.assertEqual(self.res(raw)[0]["reason"], "body hash mismatch")

    def test_header_tamper(self):
        raw = self.mk().replace(b"Monthly update", b"Urgent update")
        self.assertEqual(self.res(raw)[0]["reason"], "signature does not verify")

    def test_rsa_sha1_rejected(self):
        r = self.res(self.mk(alg="rsa-sha1"))[0]
        self.assertEqual(r["result"], "fail")
        self.assertIn("weak_algorithm", r["flags"])

    def test_expired(self):
        self.assertIn("expired", self.res(self.mk(x=int(time.time()) - 10))[0]["reason"])

    def test_revoked_missing_temp(self):
        self.assertEqual(self.res(self.mk(s="revoked"))[0]["result"], "permerror")
        self.assertEqual(self.res(self.mk(s="nokey"))[0]["result"], "permerror")
        self.assertEqual(self.res(self.mk(s="tmp"))[0]["result"], "temperror")

    def test_weak_key_flag(self):
        r = self.res(self.mk(s="weak", key="rsa1024.pem"))[0]
        self.assertEqual(r["result"], "pass")
        self.assertIn("weak_rsa_key", r["flags"])

    def test_wrong_key(self):
        r = self.res(self.mk(s="weak"))[0]  # signed with 2048 key, DNS has 1024 key
        self.assertEqual(r["result"], "fail")

    def test_h_without_from(self):
        self.assertEqual(self.res(self.mk(h=("to", "subject")))[0]["result"], "permerror")

    def test_tag_syntax(self):
        self.assertRaises(ValueError, dkim.parse_tags, "a=1; a=2")
        self.assertRaises(ValueError, dkim.parse_tags, "1a=b")

    def test_canon_body(self):
        self.assertEqual(dkim.canon_body(b"", "simple"), b"\r\n")
        self.assertEqual(dkim.canon_body(b"", "relaxed"), b"")
        self.assertEqual(dkim.canon_body(b" C \r\nD \t E\r\n\r\n\r\n", "relaxed"), b" C\r\nD E\r\n")
        self.assertEqual(dkim.canon_header(b"A: X\r\n", "relaxed"), b"a:X\r\n")
        self.assertEqual(dkim.canon_header(b"B : Y\t\r\n\tZ  \r\n", "relaxed"), b"b:Y Z\r\n")


# ------------------------------------------------------------------- SPF
class TestSPF(unittest.TestCase):
    def ev(self, dns, ip, frm="a@d.test", helo="h.test"):
        return spf.evaluate(StaticResolver(dns), ip, frm, helo)

    def test_basic(self):
        d = {"txt": {"d.test": ["v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"]}}
        self.assertEqual(self.ev(d, "192.0.2.5")["result"], "pass")
        self.assertEqual(self.ev(d, "2001:db8::1")["result"], "pass")
        self.assertEqual(self.ev(d, "198.51.100.1")["result"], "fail")

    def test_qualifiers_and_default(self):
        for rec, want in (("v=spf1 ~all", "softfail"), ("v=spf1 ?all", "neutral"),
                          ("v=spf1", "neutral"), ("v=spf1 +all", "pass")):
            self.assertEqual(self.ev({"txt": {"d.test": [rec]}}, "192.0.2.1")["result"], want, rec)
        self.assertIn("+all", " ".join(self.ev({"txt": {"d.test": ["v=spf1 +all"]}}, "192.0.2.1")["notes"]))

    def test_a_mx_cidr(self):
        d = {"txt": {"d.test": ["v=spf1 a/30 mx -all"]}, "a": {"d.test": ["192.0.2.8"], "mx1.d.test": ["198.51.100.7"]},
             "mx": {"d.test": [[10, "mx1.d.test"]]}}
        self.assertEqual(self.ev(d, "192.0.2.11")["result"], "pass")
        self.assertEqual(self.ev(d, "192.0.2.12")["result"], "fail")
        self.assertEqual(self.ev(d, "198.51.100.7")["result"], "pass")

    def test_include_redirect(self):
        d = {"txt": {"d.test": ["v=spf1 include:i.test redirect=r.test"], "i.test": ["v=spf1 ip4:192.0.2.1 -all"],
                     "r.test": ["v=spf1 ip4:192.0.2.2 ~all"]}}
        self.assertEqual(self.ev(d, "192.0.2.1")["result"], "pass")
        self.assertEqual(self.ev(d, "192.0.2.2")["result"], "pass")
        self.assertEqual(self.ev(d, "192.0.2.3")["result"], "softfail")
        d["txt"]["d.test"] = ["v=spf1 include:none.test -all"]
        self.assertEqual(self.ev(d, "192.0.2.1")["result"], "permerror")

    def test_limits(self):
        txt = {"d.test": ["v=spf1 " + " ".join("include:i%d.test" % i for i in range(11)) + " -all"]}
        for i in range(11):
            txt["i%d.test" % i] = ["v=spf1 -all"]
        r = self.ev({"txt": txt}, "192.0.2.1")
        self.assertEqual(r["result"], "permerror")
        self.assertIn("10 DNS", r["reason"])
        r = self.ev({"txt": {"d.test": ["v=spf1 a:x1.test a:x2.test a:x3.test -all"]}}, "192.0.2.1")
        self.assertEqual(r["result"], "permerror")
        self.assertIn("void", r["reason"])

    def test_loop_terminates(self):
        r = self.ev({"txt": {"d.test": ["v=spf1 include:d.test -all"]}}, "192.0.2.1")
        self.assertEqual(r["result"], "permerror")

    def test_multiple_records_and_none_and_temp(self):
        self.assertEqual(self.ev({"txt": {"d.test": ["v=spf1 -all", "v=spf1 +all"]}}, "192.0.2.1")["result"], "permerror")
        self.assertEqual(self.ev({"txt": {}}, "192.0.2.1")["result"], "none")
        self.assertEqual(self.ev({"fail": ["d.test"]}, "192.0.2.1")["result"], "temperror")

    def test_macros_exists(self):
        d = {"txt": {"d.test": ["v=spf1 exists:%{ir}.%{l1r-}.%{d} -all"]},
             "a": {"1.2.0.192.x.d.test": ["127.0.0.2"]}}
        # RFC 7208 7.4: %{l1r-} of "strong-bad" is "strong"
        self.assertEqual(self.ev(d, "192.0.2.1", "x-a@d.test")["result"], "pass")
        self.assertEqual(self.ev(d, "192.0.2.1", "y-a@d.test")["result"], "fail")
        ev = spf.SPFEval(StaticResolver({}), "192.0.2.3", "strong-bad@email.example.com", "h")
        self.assertEqual(ev.expand("%{l1r-}", "email.example.com"), "strong")
        self.assertEqual(ev.expand("%{ir}.%{v}._spf.%{d2}", "email.example.com"),
                         "3.2.0.192.in-addr._spf.example.com")
        ev = spf.SPFEval(StaticResolver({}), "2001:db8::1", "u@d.test", "h")
        self.assertTrue(ev.expand("%{ir}", "d").startswith("1.0.0.0"))
        self.assertEqual(ev.expand("%{d2}", "a.b.c.d"), "c.d")

    def test_bad_syntax(self):
        for rec in ("v=spf1 foo -all", "v=spf1 ip4:300.1.1.1 -all", "v=spf1 ip4:192.0.2.0/33 -all",
                    "v=spf1 redirect=a.test redirect=b.test"):
            self.assertEqual(self.ev({"txt": {"d.test": [rec]}}, "192.0.2.1")["result"], "permerror", rec)


# ----------------------------------------------------------------- DMARC
class TestDMARC(unittest.TestCase):
    def test_parse(self):
        r = dmarc.parse_record("v=DMARC1; p=quarantine; sp=none; adkim=s; pct=50")
        self.assertEqual((r["p"], r["sp"], r["adkim"], r["aspf"], r["pct"]), ("quarantine", "none", "s", "r", 50))
        self.assertIsNone(dmarc.parse_record("v=spf1 -all"))

    def test_eval(self):
        pas = [{"result": "pass", "d": "mail.example.com"}]
        self.assertEqual(dmarc.evaluate(R, "example.com", "fail", "x.test", pas)["result"], "pass")
        r = dmarc.evaluate(R, "example.com", "pass", "other.test", [])
        self.assertEqual((r["result"], r["policy"], r["disposition"]), ("fail", "reject", "reject"))
        # subdomain falls back to org record and uses sp
        r = dmarc.evaluate(R, "news.bank.example", "fail", "", [])
        self.assertEqual((r["record_domain"], r["policy"]), ("bank.example", "quarantine"))
        # strict alignment
        s = StaticResolver({"txt": {"_dmarc.example.com": ["v=DMARC1; p=reject; adkim=s; aspf=s"]}})
        self.assertEqual(dmarc.evaluate(s, "example.com", "pass", "mail.example.com", pas)["result"], "fail")
        self.assertEqual(dmarc.evaluate(StaticResolver({}), "example.com", "pass", "example.com", [])["result"], "none")
        self.assertEqual(dmarc.evaluate(StaticResolver({"fail": ["_dmarc.example.com"]}), "example.com", "pass",
                                        "example.com", [])["result"], "temperror")


# ------------------------------------------------- end-to-end scenarios
class TestScenarios(unittest.TestCase):
    def test_I01_legit_signed_aligned(self):
        h = list(BASE_H)
        raw = build(["Return-Path: <b@example.com>"] + h, BODY, dkim_sign(h, BODY), [rcv("192.0.2.10")])
        r = run(raw)
        la = r["details"]["local_auth"]
        self.assertEqual((la["spf"]["result"], la["dkim"][0]["result"], la["dmarc"]["result"]), ("pass", "pass", "pass"))
        self.assertEqual(r["verdict"], "no_issue_detected", r["findings"])
        self.assertFalse(r["authenticated_but_risky"])

    def test_I02_spoof_reject_policy(self):
        h = ["From: Bank <alerts@bank.example>"] + BASE_H[1:]
        raw = build(["Return-Path: <x@bank.example>"] + h, BODY, None, [rcv("198.51.100.9", "mx.evil.test")])
        r = run(raw)
        self.assertTrue({"local_spf_fail", "local_dmarc_fail"} <= ids(r))
        self.assertEqual(r["details"]["local_auth"]["dmarc"]["disposition"], "reject")
        self.assertIn(r["verdict"], ("suspicious", "likely_malicious"))

    def test_I03_length_tag_append_attack(self):
        h = list(BASE_H)
        sig = dkim_sign(h, BODY, l=len(dkim.canon_body(BODY, "relaxed")))
        evil = BODY + b"URGENT: verify your account at http://198.51.100.7/login\r\n"
        r = run(build(["Return-Path: <b@example.com>"] + h, evil, sig, [rcv("192.0.2.10")]))
        self.assertEqual(r["details"]["local_auth"]["dkim"][0]["result"], "pass")
        self.assertIn("dkim_body_length_unsigned_content", ids(r))
        self.assertIn(r["verdict"], ("suspicious", "likely_malicious"))

    def test_I04_extra_from_injection(self):
        h = list(BASE_H)
        sig = dkim_sign(h, BODY)
        raw = build(["Return-Path: <b@example.com>"] + h, BODY, sig,
                    [rcv("192.0.2.10"), "From: CEO <ceo@example.com>"])
        r = run(raw)
        self.assertIn("dkim_unsigned_extra_from", ids(r))
        self.assertEqual(r["verdict"], "likely_malicious")

    def test_I05_receiver_lies(self):
        h = ["From: Bank <alerts@bank.example>"] + BASE_H[1:]
        ar = "Authentication-Results: %s; spf=pass smtp.mailfrom=bank.example; dmarc=pass header.from=bank.example" % MX
        raw = build(["Return-Path: <x@bank.example>"] + h, BODY, None, [ar, rcv("198.51.100.9", "mx.evil.test")])
        r = run(raw)
        self.assertIn("receiver_vs_local_disagree", ids(r))

    def test_I06_fully_authenticated_phish_stays_flagged(self):
        h = ["From: Example Support <support@attacker.test>", "To: user@example.org",
             "Subject: Verify", "Date: Thu, 03 Dec 2026 10:00:00 +0900", "Message-ID: <p@attacker.test>",
             "MIME-Version: 1.0", "Content-Type: text/html; charset=utf-8"]
        body = b'<p>Account suspended.</p><a href="https://example-com.attacker.test/login">https://www.example.com/login</a>\r\n'
        raw = build(["Return-Path: <b@attacker.test>"] + h, body, dkim_sign(h, body, d="attacker.test"),
                    [rcv("198.51.100.20", "mx.attacker.test")])
        r = run(raw)
        self.assertEqual(r["details"]["local_auth"]["dmarc"]["result"], "pass")
        self.assertIn(r["verdict"], ("suspicious", "likely_malicious"))
        self.assertTrue(r["authenticated_but_risky"])

    def test_I07_no_dns_is_not_verified(self):
        h = list(BASE_H)
        r = intel.analyze(build(h, BODY, dkim_sign(h, BODY), [rcv("192.0.2.10")]), CFG, None)
        self.assertIsNone(r["details"]["local_auth"]["spf"])
        self.assertIn("NOT_VERIFIED", r["details"]["local_auth"]["note"])

    def test_I08_transport_tls(self):
        old = rcv("192.0.2.10", extra="with ESMTP id 1 (using TLSv1 with cipher AES128-SHA)")
        plain = rcv("192.0.2.10", extra="with SMTP")
        self.assertIn("smtp_weak_tls_version", ids(run(build(BASE_H, BODY, None, [old]))))
        self.assertIn("smtp_no_tls_at_boundary", ids(run(build(BASE_H, BODY, None, [plain]))))
        good = run(build(BASE_H, BODY, None, [rcv("192.0.2.10")]))
        self.assertEqual(good["details"]["transport"][0]["tls_version"], "TLSv1.3")
        self.assertFalse({"smtp_weak_tls_version", "smtp_no_tls_at_boundary"} & ids(good))

    def test_I09_fake_signature_claim(self):
        body = "このメールは電子署名されています。電子署名済み。https://www.example.com/\r\n".encode()
        r = run(build(BASE_H, body, None, [rcv("192.0.2.10")]))
        self.assertIn("signature_claim_without_signature", ids(r))


# ---------------------------------------------------------------- S/MIME
def _mkca():
    ext = os.path.join(T, "ext.cnf")
    with open(ext, "w") as fh:
        fh.write("[req]\ndistinguished_name=dn\n[dn]\n"
                 "[leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                 "extendedKeyUsage=emailProtection\nsubjectAltName=email:alice@example.com\n"
                 "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign,cRLSign\n")
    sh([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
        "-subj", "/CN=MGM Test CA", "-days", "30", "-extensions", "ca", "-config", ext])
    sh([OPENSSL, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "alice.key", "-out", "alice.csr",
        "-subj", "/CN=Alice/emailAddress=alice@example.com", "-config", ext])
    sh([OPENSSL, "x509", "-req", "-in", "alice.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "alice.pem", "-days", "30", "-extfile", ext, "-extensions", "leaf"])
    sh([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "mal.key", "-out", "mal.pem",
        "-subj", "/CN=Self/emailAddress=alice@example.com", "-days", "30", "-config", ext])


try:
    _mkca()
    SMIME_OK = True
except RuntimeError as _e:  # pragma: no cover
    SMIME_OK = str(_e)


def smime_msg(from_addr, signer="alice", text=b"Quarterly report attached.\r\n"):
    with open(os.path.join(T, "content.txt"), "wb") as fh:
        fh.write(text)
    signed = sh([OPENSSL, "smime", "-sign", "-in", "content.txt", "-signer", signer + ".pem",
                 "-inkey", signer + ".key", "-text"])
    hdr = ("From: %s\r\nTo: user@example.org\r\nSubject: signed\r\nDate: Thu, 03 Dec 2026 10:00:00 +0900\r\n"
           "Message-ID: <s@example.com>\r\n" % from_addr).encode()
    return rcv("192.0.2.10").encode() + b"\r\n" + hdr + dkim.to_crlf(signed)


class TestSMIME(unittest.TestCase):
    cfg = dict(CFG, smime_ca_file=os.path.join(T, "ca.pem"))

    def setUp(self):
        self.assertIs(SMIME_OK, True, "S/MIME CA setup failed: %s" % SMIME_OK)

    def test_valid_trusted(self):
        r = intel.analyze(smime_msg("Alice <alice@example.com>"), self.cfg, None)
        sm = r["details"]["signatures"]["smime"]
        self.assertEqual((sm["signature"], sm["chain"]), ("pass", "VERIFIED"))
        self.assertFalse({i for i in ids(r) if i.startswith("smime_")})

    def test_signer_from_mismatch(self):
        r = intel.analyze(smime_msg("CEO <ceo@example.com>"), self.cfg, None)
        self.assertIn("smime_signer_from_mismatch", ids(r))
        self.assertIn(r["verdict"], ("suspicious", "likely_malicious"))

    def test_tampered(self):
        raw = smime_msg("Alice <alice@example.com>").replace(b"Quarterly", b"Quarter1y")
        self.assertIn("smime_signature_invalid", ids(intel.analyze(raw, self.cfg, None)))

    def test_self_signed_untrusted(self):
        r = intel.analyze(smime_msg("Alice <alice@example.com>", "mal"), self.cfg, None)
        self.assertTrue({"smime_untrusted_chain", "smime_self_signed"} <= ids(r))

    def test_no_ca_not_verified(self):
        r = intel.analyze(smime_msg("Alice <alice@example.com>"), CFG, None)
        self.assertEqual(r["details"]["signatures"]["smime"]["chain"], "NOT_VERIFIED")
        self.assertIn("smime_chain_not_checked", ids(r))

    def test_misplaced_p7s(self):
        p7 = base64.b64encode(b"0\x82fake").decode()
        raw = (rcv("192.0.2.10") + "\r\nFrom: a@example.com\r\nTo: b@example.org\r\nSubject: x\r\n"
               "Date: Thu, 03 Dec 2026 10:00:00 +0900\r\nMessage-ID: <m@example.com>\r\nMIME-Version: 1.0\r\n"
               'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nPay now.\r\n'
               '--B\r\nContent-Type: application/pkcs7-signature; name="smime.p7s"\r\n'
               'Content-Disposition: attachment; filename="smime.p7s"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
               + p7 + "\r\n--B--\r\n").encode()
        self.assertIn("smime_signature_misplaced", ids(intel.analyze(raw, CFG, None)))

    def test_cert_inspect(self):
        info = pkiutil.inspect_cert(rb(os.path.join(T, "alice.pem")))
        self.assertEqual((info["family"], info["key_bits"], info["is_ca"]), ("rsa", 2048, False))
        self.assertIn("alice@example.com", info["emails"])
        self.assertLessEqual(info["days_left"], 30)
        fids = {f["id"] for f in pkiutil.cert_findings(info, warn_days=60)}
        self.assertTrue({"cert_expiring", "cert_quantum_vulnerable"} <= fids)
        self.assertTrue(pkiutil.inspect_cert(rb(os.path.join(T, "ca.pem")))["is_ca"])


# ---------------------------------------------------------------- OpenPGP
def pgp_sig_packet(uid="Mallory <m@evil.test>", hash_id=2, pk=1):
    def sub(t, v):
        return bytes([len(v) + 1, t]) + v
    hashed = sub(2, struct.pack(">I", 1764720000)) + sub(28, uid.encode())
    unhashed = sub(16, bytes.fromhex("0123456789abcdef"))
    body = bytes([4, 0x00, pk, hash_id]) + struct.pack(">H", len(hashed)) + hashed + \
        struct.pack(">H", len(unhashed)) + unhashed + b"\xaa\xbb" + b"\x00\x08\xff"
    return bytes([0xC2, len(body)]) + body


class TestPGP(unittest.TestCase):
    def test_parse(self):
        info = sigparts.parse_pgp_signature(pgp_sig_packet())
        self.assertEqual((info["pubkey_alg"], info["hash_alg"], info["signer_uid"], info["issuer_key_id"]),
                         ("RSA", "SHA1", "Mallory <m@evil.test>", "0123456789abcdef"))

    def test_inline_signed_mismatch(self):
        arm = base64.b64encode(pgp_sig_packet()).decode()
        body = ("-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA1\r\n\r\nPay invoice 42.\r\n"
                "-----BEGIN PGP SIGNATURE-----\r\n\r\n%s\r\n=AAAA\r\n-----END PGP SIGNATURE-----\r\n" % arm).encode()
        r = intel.analyze(build(BASE_H, body, None, [rcv("192.0.2.10")]), CFG, None)
        self.assertTrue({"pgp_signer_uid_mismatch", "pgp_weak_hash", "pgp_not_verified"} <= ids(r))

    def test_garbage(self):
        for g in (b"", b"\x00\x01", b"-----BEGIN PGP SIGNATURE-----\n\n!!!\n-----END PGP SIGNATURE-----"):
            self.assertIn("error", sigparts.parse_pgp_signature(g))


# ------------------------------------------------------ MTA-STS / DNS watch
class TestTransportDNS(unittest.TestCase):
    POL = "version: STSv1\nmode: enforce\nmx: *.mail.example.com\nmx: mx.example.com\nmax_age: 604800\n"

    def snap(self, **over):
        d = {"txt": {"_mta-sts.example.com": ["v=STSv1; id=20261204"],
                     "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"]},
             "mx": {"example.com": [[10, "a.mail.example.com"], [20, "mx.example.com"]]}}
        d["txt"].update(over)
        return StaticResolver(d)

    def test_sts_enforce(self):
        r = transport.evaluate_mta_sts(self.snap(), "example.com", self.POL)
        self.assertEqual(r["status"], "ENFORCE")
        self.assertEqual(r["issues"], [])

    def test_sts_mismatch_and_wildcard_depth(self):
        self.assertFalse(transport.mx_matches("*.example.com", "a.b.example.com"))
        self.assertTrue(transport.mx_matches("*.example.com", "a.example.com"))
        pol = self.POL.replace("mx: mx.example.com\n", "")
        self.assertEqual(transport.evaluate_mta_sts(self.snap(), "example.com", pol)["status"], "ENFORCE_MISMATCH")

    def test_sts_missing_invalid_unfetched(self):
        r = transport.evaluate_mta_sts(StaticResolver({}), "example.com")
        self.assertEqual(r["status"], "NOT_DEPLOYED")
        self.assertEqual(transport.evaluate_mta_sts(self.snap(), "example.com")["status"], "TXT_ONLY_POLICY_NOT_FETCHED")
        self.assertEqual(transport.evaluate_mta_sts(self.snap(), "example.com", "version: STSv2\n")["status"], "INVALID")

    def test_posture(self):
        snap = {"txt": {"d.test": ["v=spf1 +all"], "_dmarc.d.test": ["v=DMARC1; p=none"],
                        "s1._domainkey.d.test": ["v=DKIM1; k=rsa; p=" + RSA1024_PUB]}}
        got = {f["id"] for f in dnswatch.posture(snap, "d.test", ["s1", "s2"])}
        self.assertTrue({"spf_plus_all", "dmarc_p_none", "dmarc_no_rua", "dkim_rsa_lt_2048",
                         "dkim_selector_missing", "mta_sts_missing", "tlsrpt_missing"} <= got)

    def test_dig_parse_skips_cname(self):
        lines = ["sig1.dkim.example.com.at.provider.example.", '"v=DKIM1; k=rsa; " "p=AAAA"', '"plain"']
        self.assertEqual(dnswatch.parse_dig_txt(lines), ["v=DKIM1; k=rsa; p=AAAA", "plain"])

    def test_posture_org_dmarc_fallback(self):
        snap = {"txt": {"sub.d.test": ["v=spf1 -all"], "_dmarc.d.test": ["v=DMARC1; p=reject; sp=none; rua=mailto:r@d.test"]}}
        got = {f["id"]: f for f in dnswatch.posture(snap, "sub.d.test")}
        self.assertIn("dmarc_inherited_from_org", got)
        self.assertNotIn("dmarc_missing", got)
        self.assertIn("dmarc_p_none", got)  # sp=none governs the subdomain

    def test_diff(self):
        base = {"txt": {"d.test": ["v=spf1 ip4:192.0.2.0/24 -all"], "_dmarc.d.test": ["v=DMARC1; p=reject"]},
                "mx": {"d.test": [[10, "mx.d.test"]]}}
        new = {"txt": {"d.test": ["v=spf1 +all"], "_dmarc.d.test": ["v=DMARC1; p=none"]},
               "mx": {"d.test": [[10, "mx.evil.test"]]}}
        ch = {c["kind"]: c["severity"] for c in dnswatch.diff_snapshots(base, new)}
        self.assertEqual(ch, {"spf": "critical", "dmarc": "critical", "mx": "high"})
        self.assertEqual(dnswatch.diff_snapshots(base, base), [])


class TestCLIIntel(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(PKG, "mgo.py")] + list(args),
                              capture_output=True, text=True)

    def test_scan_with_snapshot_and_dns_commands(self):
        d = tempfile.mkdtemp()
        try:
            v = os.path.join(HERE, "vectors")
            log = os.path.join(d, "a.jsonl")
            p = self.cli("scan", os.path.join(v, "rfc8463-A3.eml"), "--audit-log", log,
                         "--dns-snapshot", os.path.join(v, "rfc8463-dns.json"))
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(log + ".reports.jsonl") as fh:      # reports sidecar (BOZE store)
                rep = json.loads(fh.readline())
            self.assertEqual([x["result"] for x in rep["details"]["local_auth"]["dkim"]],
                             ["pass", "pass"])
            self.assertEqual(self.cli("verify", "--audit-log", log).returncode, 0)
            weak = os.path.join(d, "weak.json")
            with open(weak, "w") as fh:
                json.dump({"txt": {"d.test": ["v=spf1 +all"]}}, fh)
            p = self.cli("dns-check", "--snapshot", weak, "--domain", "d.test")
            self.assertEqual(p.returncode, 4)
            self.assertIn("spf_plus_all", p.stdout)
            p = self.cli("dns-diff", os.path.join(v, "rfc8463-dns.json"), weak)
            self.assertEqual(p.returncode, 4)
            p = self.cli("dns-collect", "--domain", "d.test", "--out", weak)
            self.assertEqual(p.returncode, 3)  # never overwrites; no query was made
        finally:
            shutil.rmtree(d)


class TestFuzzIntel(unittest.TestCase):
    def test_fuzz(self):
        import random
        rnd = random.Random(7)
        h = list(BASE_H)
        seed = build(["Return-Path: <b@example.com>"] + h, BODY, dkim_sign(h, BODY), [rcv("192.0.2.10")])
        for _ in range(300):
            b = bytearray(seed)
            for _ in range(rnd.randint(1, 20)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            json.dumps(intel.analyze(bytes(b), CFG, R))


class TestReviewFixesPR243(unittest.TestCase):
    """Regression tests for the PR #243 review (findings 1, 2, 5, 6, 7, 8)."""

    def test_R1_truncated_pgp_packet_does_not_crash_the_report(self):
        for g in (b"\xc2", b"\xc2\x05\x04", b"\x88", b"\xc2\xff"):
            self.assertIn("error", sigparts.parse_pgp_signature(g), g)
        full = pgp_sig_packet()
        for n in range(len(full)):  # every truncation: a dict, never an exception
            self.assertIsInstance(sigparts.parse_pgp_signature(full[:n]), dict)
        arm = base64.b64encode(b"\xc2").decode()
        body = ("Click https://login.example.net@203.0.113.9/x\r\n-----BEGIN PGP SIGNED MESSAGE-----\r\n"
                "Hash: SHA256\r\n\r\nx\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\n%s\r\n"
                "-----END PGP SIGNATURE-----\r\n" % arm).encode()
        r = intel.analyze(build(BASE_H, body, None, [rcv("192.0.2.10")]), CFG, None)
        self.assertNotIn("analyzer_error", ids(r))
        self.assertIn("url_userinfo", ids(r))  # other findings survive

    def test_R2_extra_certificate_in_bag_does_not_vouch_for_from(self):
        self.assertIs(SMIME_OK, True)
        ext = os.path.join(T, "bob.cnf")
        with open(ext, "w") as fh:
            fh.write("[req]\ndistinguished_name=dn\n[dn]\n[leaf]\nbasicConstraints=CA:FALSE\n"
                     "keyUsage=digitalSignature\nextendedKeyUsage=emailProtection\n"
                     "subjectAltName=email:bob@example.com\n")
        sh([OPENSSL, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "bob.key", "-out", "bob.csr",
            "-subj", "/CN=Bob/emailAddress=bob@example.com", "-config", ext])
        sh([OPENSSL, "x509", "-req", "-in", "bob.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "bob.pem", "-days", "30", "-extfile", ext, "-extensions", "leaf"])
        with open(os.path.join(T, "content.txt"), "wb") as fh:
            fh.write(b"Wire the money today.\r\n")
        # signed by alice, with bob's (unrelated) certificate added to the bag
        signed = sh([OPENSSL, "smime", "-sign", "-in", "content.txt", "-signer", "alice.pem",
                     "-inkey", "alice.key", "-certfile", "bob.pem", "-text"])
        hdr = (b"From: Bob <bob@example.com>\r\nTo: user@example.org\r\nSubject: s\r\n"
               b"Date: Thu, 03 Dec 2026 10:00:00 +0900\r\nMessage-ID: <b@example.com>\r\n")
        raw = rcv("192.0.2.10").encode() + b"\r\n" + hdr + dkim.to_crlf(signed)
        r = intel.analyze(raw, dict(CFG, smime_ca_file=os.path.join(T, "ca.pem")), None)
        sm = r["details"]["signatures"]["smime"]
        self.assertEqual(sm["signature"], "pass")
        self.assertEqual([s["emails"] for s in sm["signers"]], [["alice@example.com"]])  # bob not counted
        self.assertGreaterEqual(sm["bag_certificates"], 2)
        self.assertIn("smime_signer_from_mismatch", ids(r))

    def test_R5_helo_literal_is_not_the_peer_ip(self):
        from mail_guard_offline import mgm_lib
        p = mgm_lib.parse_received("from [10.0.0.5] (evil.example [198.51.100.7]) by mx.cloudflare.net; "
                                   "Thu, 03 Dec 2026 01:00:05 +0000")
        self.assertEqual((p["ips"][0], p["peer_ips"], p["helo_ip"]), ("198.51.100.7", ["198.51.100.7"], "10.0.0.5"))
        top = "Received: from [192.0.2.10] (evil.example [198.51.100.7]) by %s with ESMTPS id 1; " \
              "Thu, 03 Dec 2026 01:00:05 +0000" % MX
        h = ["Return-Path: <b@example.com>"] + BASE_H
        r = run(build(h, BODY, None, [top]))
        self.assertEqual(r["details"]["local_auth"]["envelope"]["ip"], "198.51.100.7")
        self.assertIn("local_spf_fail", ids(r))  # 198.51.100.7 is not in example.com's SPF
        r2 = run(build(BASE_H, BODY, None, [top.replace("[192.0.2.10]", "[10.0.0.5]").replace(
            "198.51.100.7", "192.0.2.10")]))
        self.assertNotIn("boundary_ip_not_public", ids(r2))  # private HELO literal, public peer

    def test_R6_trusted_ar_without_any_received_is_not_trusted(self):
        h = BASE_H + ["Authentication-Results: %s; spf=pass smtp.mailfrom=bank.example; dkim=pass "
                      "header.d=bank.example; dmarc=pass header.from=bank.example" % MX]
        h[0] = "From: Bank <alerts@bank.example>"
        r = intel.analyze(build(h, BODY), CFG, None)
        self.assertIn("forged_auth_results", ids(r))
        self.assertNotEqual(r["details"]["auth"].get("dmarc"), "pass")

    def test_R7_redacted_report_holds_no_mailbox_or_url_path(self):
        from mail_guard_offline import mgm_lib
        h = ["From: <>", "To: victim.person@example.org", "Subject: secret subject",
             "Date: Thu, 03 Dec 2026 10:00:00 +0900", "Message-ID: no-at-sign-msgid",
             "X-Originating-IP: [198.51.100.44]", "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"]
        body = b"Reset: https://user:pw@login.example.net/reset?email=victim.person@example.org&t=TOKEN123\r\n" \
               b"Contact mallory.sender@attacker.test\r\n"
        rep = mgm_lib.redact_report(intel.analyze(build(h, body, None, [rcv("192.0.2.10")]), CFG, None))
        dump = json.dumps(rep)
        for leak in ("victim.person", "mallory.sender", "TOKEN123", "user:pw", "no-at-sign-msgid",
                     "198.51.100.44", "secret subject"):
            self.assertNotIn(leak, dump, leak)
        self.assertIn("login.example.net", dump)  # hosts stay readable for triage
        self.assertTrue(rep["redacted"])

    def test_R8_tls_boundary_is_our_lowest_hop_not_the_top_one(self):
        internal = "Received: from mx.cloudflare.net by inbox.mx.cloudflare.net with LMTP id 2; " \
                   "Thu, 03 Dec 2026 01:00:06 +0000"
        plain_ext = rcv("192.0.2.10", extra="with SMTP")
        r = run(build(BASE_H, BODY, None, [internal, plain_ext]))
        self.assertIn("smtp_no_tls_at_boundary", ids(r))   # the external hop had no TLS
        r2 = run(build(BASE_H, BODY, None, [internal, rcv("192.0.2.10")]))
        self.assertNotIn("smtp_no_tls_at_boundary", ids(r2))  # internal LMTP hop is not judged


if __name__ == "__main__":
    try:
        unittest.main(verbosity=1)
    finally:
        shutil.rmtree(T, ignore_errors=True)
