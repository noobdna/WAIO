#!/usr/bin/env python3
"""MAIL GUARD monitor tests: unit, integration (CLI), and detection eval.

Network is disabled for the whole run (socket.socket raises) to prove the
analyzer never reaches out. Temp dirs only. Run: python3 -I test_mgm.py
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PKG = os.path.join(REPO, "security", "mail_guard_offline")
sys.path.append(os.path.join(REPO, "security"))
sys.path.insert(0, HERE)
from mail_guard_offline import mgm_lib as L  # noqa: E402
import gen_fixtures  # noqa: E402


class _NoNet(socket.socket):
    def __init__(self, *a, **k):
        raise AssertionError("network access attempted")


socket.socket = _NoNet
with open(os.path.join(HERE, "fixtures-config.json"), encoding="utf-8") as _fh:
    CFG = {k: v for k, v in json.load(_fh).items() if k != "_comment"}


def rb(path):
    with open(path, "rb") as fh:
        return fh.read()


def wt(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def rt(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def run(raw, cfg=CFG):
    return L.analyze_bytes(raw, cfg)


def ids(rep):
    return {f["id"] for f in rep["findings"]}


# ------------------------------------------------------------------ unit
class TestParsers(unittest.TestCase):
    def test_org_domain(self):
        self.assertEqual(L.org_domain("a.b.example.com"), "example.com")
        self.assertEqual(L.org_domain("mail.example.co.jp"), "example.co.jp")
        self.assertEqual(L.org_domain("evil.github.io"), "evil.github.io")
        self.assertEqual(L.org_domain("x.evil.pages.dev"), "evil.pages.dev")
        self.assertEqual(L.org_domain("EXAMPLE.COM."), "example.com")

    def test_alignment(self):
        self.assertTrue(L.relaxed_aligned("mail.example.com", "example.com"))
        self.assertFalse(L.relaxed_aligned("example.com", "example.net"))
        self.assertFalse(L.relaxed_aligned("a.github.io", "b.github.io"))
        self.assertFalse(L.relaxed_aligned("", ""))

    def test_parse_ar(self):
        p = L.parse_auth_results(
            "mx.cloudflare.net; dkim=pass (2048-bit key) header.d=example.com "
            "header.s=s1; spf=softfail (comment; with semicolon?) "
            "smtp.mailfrom=b@example.net; dmarc=fail header.from=example.com")
        self.assertEqual(p["authserv_id"], "mx.cloudflare.net")
        m = {r["method"]: r for r in p["results"]}
        self.assertEqual(m["dkim"]["result"], "pass")
        self.assertEqual(m["dkim"]["props"]["header.d"], "example.com")
        self.assertEqual(m["spf"]["result"], "softfail")
        self.assertEqual(m["dmarc"]["props"]["header.from"], "example.com")

    def test_parse_ar_empty_value_does_not_eat_next(self):
        p = L.parse_auth_results("mx.cloudflare.net; dkim=none header.d= header.s=s1; dmarc=fail")
        self.assertNotIn("header.d", p["results"][0]["props"])
        self.assertEqual(p["results"][0]["props"]["header.s"], "s1")

    def test_parse_ar_quoted_and_nested_comment(self):
        p = L.parse_auth_results('a.example; spf=pass ((nested)) smtp.mailfrom="x@y.example"')
        self.assertEqual(p["results"][0]["props"]["smtp.mailfrom"], "x@y.example")

    def test_parse_received(self):
        r = L.parse_received("from a.example (a.example [192.0.2.1]) by mx.cloudflare.net "
                             "with ESMTPS; Thu, 03 Dec 2026 01:00:05 +0000")
        self.assertEqual(r["from"], "a.example")
        self.assertEqual(r["by"], "mx.cloudflare.net")
        self.assertEqual(r["ips"], ["192.0.2.1"])
        self.assertIsNotNone(r["ts"])
        r6 = L.parse_received("from x ([IPv6:2001:db8::1]) by y; bad date")
        self.assertEqual(r6["ips"], ["2001:db8::1"])
        self.assertIsNone(r6["ts"])

    def test_ip_class(self):
        self.assertEqual(L.ip_class("10.0.0.1"), "private")
        self.assertEqual(L.ip_class("127.0.0.1"), "loopback")
        self.assertEqual(L.ip_class("192.0.2.1"), "documentation")
        self.assertEqual(L.ip_class("192.0.2.1", True), "public")
        self.assertEqual(L.ip_class("8.8.8.8"), "public")
        self.assertEqual(L.ip_class("nope"), "invalid")


class TestLookalike(unittest.TestCase):
    P = ["example.com", "noobdna.example"]

    def test_hits(self):
        for d in ("examp1e.com", "exarnple.com", "example.co", "example-com.test",
                  "secure.examp1e.com", "noobdna-support.test",
                  "ex\u0430mple.com".encode("idna").decode()):
            self.assertIsNotNone(L.lookalike_of(d, self.P), d)

    def test_misses(self):
        for d in ("example.com", "mail.example.com", "unrelated.test", "exam.test",
                  "192.0.2.1", "", "github.io"):
            self.assertIsNone(L.lookalike_of(d, self.P), d)

    def test_lev1(self):
        self.assertFalse(L._lev1("example", "exampel"))  # transposition = 2 edits (known gap)
        self.assertTrue(L._lev1("example", "exampl"))
        self.assertTrue(L._lev1("example", "exbmple"))
        self.assertFalse(L._lev1("example", "exbmpld"))


class TestUrls(unittest.TestCase):
    def host(self, u):
        return L.url_host(u)[0]

    def test_userinfo(self):
        self.assertEqual(L.url_host("https://www.bank.example@evil.test/x"),
                         ("evil.test", "www.bank.example"))
        self.assertEqual(self.host("https://a@b@evil.test/"), "evil.test")

    def test_query_fragment_at(self):
        self.assertEqual(self.host("https://good.example?@evil.test"), "good.example")
        self.assertEqual(self.host("https://good.example#@evil.test"), "good.example")
        self.assertEqual(self.host("https://good.example/\\@evil.test"), "good.example")

    def test_backslash_and_single_slash(self):
        self.assertEqual(self.host("https:\\\\evil.test\\a"), "evil.test")
        self.assertEqual(self.host("https:/evil.test/a"), "evil.test")
        self.assertEqual(self.host("HTTPS://EVIL.TEST:8443/"), "evil.test")

    def test_integer_ip(self):
        self.assertEqual(self.host("http://3232235777/"), "192.168.1.1")
        self.assertEqual(self.host("http://0xC0A80101/"), "192.168.1.1")

    def test_entity_and_whitespace(self):
        self.assertEqual(self.host("https://evil&#46;test/"), "evil.test")
        self.assertEqual(self.host("ht\ttps://evil.test/"), "evil.test")

    def test_extract(self):
        urls = L.extract_urls(["see https://a.example/x, and www.b.example."],
                              ['<a href="http://c.example">d.example</a><form action="https://e.example/p">'])
        got = {(u["url"], u["source"]) for u in urls}
        self.assertIn(("https://a.example/x", "text"), got)
        self.assertIn(("http://www.b.example", "text"), got)
        self.assertIn(("http://c.example", "href"), got)
        self.assertIn(("https://e.example/p", "attr"), got)


class TestAuthTrust(unittest.TestCase):
    base = ("From: A <a@example.com>\r\nTo: b@example.org\r\nSubject: s\r\n"
            "Date: Thu, 03 Dec 2026 10:00:00 +0900\r\nMessage-ID: <1@example.com>\r\n\r\nhi\r\n")
    RCV = ("Received: from m.example.com (m.example.com [192.0.2.1]) by mx.cloudflare.net; "
           "Thu, 03 Dec 2026 01:00:05 +0000\r\n")
    AR_OK = "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\r\n"

    def test_top_ar_trusted(self):
        r = run((self.AR_OK + self.RCV + self.base).encode())
        self.assertTrue(r["details"]["auth"]["trusted_header_found"])
        self.assertEqual(r["details"]["auth"]["dmarc"], "pass")
        self.assertFalse(r["crypto_verified"])
        self.assertFalse(r["details"]["auth"]["crypto_verified"])

    def test_ar_below_boundary_is_forged(self):
        r = run((self.RCV + self.AR_OK + self.base).encode())
        self.assertIn("forged_auth_results", ids(r))
        self.assertFalse(r["details"]["auth"]["trusted_header_found"])
        self.assertEqual(r["verdict"], "likely_malicious")

    def test_second_trusted_ar_after_gap_is_forged(self):
        ext = ("Received: from x (x [192.0.2.9]) by relay.evil.test; "
               "Thu, 03 Dec 2026 01:00:01 +0000\r\n")
        r = run((self.AR_OK + self.RCV + ext + self.AR_OK + self.base).encode())
        self.assertIn("forged_auth_results", ids(r))
        self.assertTrue(r["details"]["auth"]["trusted_header_found"])

    def test_untrusted_authserv_never_used(self):
        r = run((self.AR_OK.replace("mx.cloudflare.net", "mx.evil.test") + self.RCV + self.base).encode())
        self.assertIsNone(r["details"]["auth"]["dmarc"])
        self.assertIn("no_trusted_auth_results", ids(r))

    def test_worst_result_wins(self):
        two = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=example.com; dkim=fail header.d=example.com\r\n"
        r = run((two + self.RCV + self.base).encode())
        self.assertEqual(r["details"]["auth"]["dkim"], "fail")

    def test_config_trusted_ids(self):
        ar = self.AR_OK.replace("mx.cloudflare.net", "mx.example.org")
        rcv = self.RCV.replace("mx.cloudflare.net", "mx.example.org")
        cfg = dict(CFG, trusted_authserv_ids=["mx.example.org"],
                   trusted_receiver_suffixes=["example.org"])
        r = run((ar + rcv + self.base).encode(), cfg)
        self.assertEqual(r["details"]["auth"]["dmarc"], "pass")


class TestAuditLog(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "a.jsonl")

    def tearDown(self):
        shutil.rmtree(self.d)

    # v0.1 logs are read-only now (LegacyAuditLog); the writer is the BOZE
    # store, covered in depth by test_auditstore.py.
    def _legacy_copy(self):
        src = os.path.join(PKG, "samples", "legacy-v01-audit-sample.jsonl")
        shutil.copy(src, self.p)
        return L.LegacyAuditLog(self.p)

    def test_legacy_chain_and_tamper(self):
        log = self._legacy_copy()
        self.assertEqual(log.verify(), (True, None))
        lines = rt(self.p).splitlines()
        lines[1] = lines[1].replace('"verdict": "not_assessed"', '"verdict": "review"', 1)
        self.assertNotEqual(lines[1], rt(self.p).splitlines()[1])
        wt(self.p, "\n".join(lines) + "\n")
        self.assertEqual(log.verify(), (False, 2))

    def test_legacy_deleted_line_detected(self):
        log = self._legacy_copy()
        lines = rt(self.p).splitlines()
        wt(self.p, "\n".join([lines[0]] + lines[2:]) + "\n")
        self.assertFalse(log.verify()[0])

    def test_legacy_reader_cannot_write(self):
        self.assertFalse(hasattr(L.LegacyAuditLog, "append"))

    def test_secret_scrub(self):
        from mail_guard_offline import auditstore
        auditstore.append(self.p, {"x": "api_key=SUPERSECRETVALUE123",
                                   "k": "-----BEGIN OPENSSH PRIVATE KEY-----"})
        body = rt(self.p + ".reports.jsonl") + rt(self.p)
        self.assertNotIn("SUPERSECRETVALUE123", body)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", body)
        self.assertEqual(auditstore.verify(self.p), (True, []))
        for f in (self.p, self.p + ".reports.jsonl"):
            self.assertEqual(oct(os.stat(f).st_mode & 0o777), "0o600")

    def test_redaction(self):
        raw = rb(os.path.join(FIX, "P01_display_name_spoof.eml"))
        r = L.redact_report(run(raw))
        s = json.dumps(r)
        self.assertNotIn("x@evil.test", s)
        self.assertNotIn("Account limited", s)
        self.assertIn("@evil.test", s)  # domain kept as evidence
        self.assertTrue(r["redacted"])


# ------------------------------------------------------------ fixtures
FIX = tempfile.mkdtemp(prefix="mgm-fix-")
gen_fixtures.main(FIX)
EXPECT = json.loads(rt(os.path.join(FIX, "expected.json")))
COMMITTED = os.path.join(HERE, "fixtures")


class TestFixturesDeterministic(unittest.TestCase):
    def test_committed_match_generator(self):
        for name in EXPECT:
            a = rb(os.path.join(FIX, name))
            b = rb(os.path.join(COMMITTED, name))
            self.assertEqual(a, b, name)


def _make_fixture_test(name, exp):
    def t(self):
        raw = rb(os.path.join(FIX, name))
        rep = run(raw)
        got = ids(rep)
        for m in exp["must_include"]:
            self.assertIn(m, got, "%s missing %s (got %s)" % (name, m, sorted(got)))
        for m in exp["must_not_include"]:
            self.assertNotIn(m, got, "%s must not have %s" % (name, m))
        json.dumps(rep)  # serializable
        self.assertEqual(rep["action_taken"], "none")
        self.assertEqual(rep["mode"], "MONITOR_ONLY")
    return t


class TestFixtureFindings(unittest.TestCase):
    pass


for _n, _e in EXPECT.items():
    setattr(TestFixtureFindings, "test_" + _n.replace(".eml", ""), _make_fixture_test(_n, _e))


class TestInputSafety(unittest.TestCase):
    def test_inputs_unchanged_and_no_writes_in_input(self):
        d = tempfile.mkdtemp()
        try:
            src = os.path.join(d, "in")
            shutil.copytree(FIX, src)
            before = {n: (os.stat(os.path.join(src, n)).st_mtime_ns,
                          L.sha256_hex(rb(os.path.join(src, n))))
                      for n in os.listdir(src)}
            log = os.path.join(d, "audit.jsonl")
            p = subprocess.run([sys.executable, "-I", os.path.join(PKG, "mgo.py"), "scan", src,
                                "--audit-log", log, "--quiet"], capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            after = {n: (os.stat(os.path.join(src, n)).st_mtime_ns,
                         L.sha256_hex(rb(os.path.join(src, n))))
                     for n in os.listdir(src)}
            self.assertEqual(before, after)
            # refuse to write the log into the input dir
            p = subprocess.run([sys.executable, "-I", os.path.join(PKG, "mgo.py"), "scan", src,
                                "--audit-log", os.path.join(src, "x.jsonl")], capture_output=True)
            self.assertEqual(p.returncode, 3)
            self.assertFalse(os.path.exists(os.path.join(src, "x.jsonl")))
        finally:
            shutil.rmtree(d)

    def test_oversize(self):
        rep = L.analyze_bytes(b"From: a@example.com\r\n\r\n" + b"x" * (L.MAX_EML_BYTES + 1))
        self.assertIn("oversize", ids(rep))

    def test_fuzz_no_crash(self):
        import random
        rnd = random.Random(1234)
        seeds = [rb(os.path.join(FIX, n)) for n in sorted(EXPECT)]
        for i in range(400):
            b = bytearray(rnd.choice(seeds))
            for _ in range(rnd.randint(1, 30)):
                if b:
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
            rep = L.analyze_bytes(bytes(b), CFG)
            json.dumps(rep)


# ------------------------------------------------------------ integration
class TestCLI(unittest.TestCase):
    def test_scan_list_report_verify(self):
        d = tempfile.mkdtemp()
        try:
            log = os.path.join(d, "audit.jsonl")
            cfgp = os.path.join(d, "cfg.json")
            wt(cfgp, json.dumps(CFG))
            cli = [sys.executable, "-I", os.path.join(PKG, "mgo.py")]
            p = subprocess.run(cli + ["scan", FIX, "--audit-log", log, "--config", cfgp],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(len(p.stdout.strip().splitlines()), len(EXPECT))
            from mail_guard_offline import auditstore
            recs, errs = auditstore.read(log)
            self.assertEqual(errs, [])
            self.assertEqual(len(recs), len(EXPECT))
            self.assertTrue(all(r["report"]["redacted"] for r in recs))
            p = subprocess.run(cli + ["list", "--audit-log", log], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0)
            self.assertIn("P02_forged_ar_below_boundary.eml", p.stdout)
            out = os.path.join(d, "r.md")
            p = subprocess.run(cli + ["report", "--audit-log", log, "--out", out],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            md = rt(out)
            self.assertIn("NOT cryptographically verified", md)
            self.assertIn("audit chain: OK", md)
            p = subprocess.run(cli + ["verify", "--audit-log", log], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0)
            with open(log + ".reports.jsonl", "a") as fh:
                fh.write('{"verdict": "no_issue_detected"}\n')
            p = subprocess.run(cli + ["verify", "--audit-log", log], capture_output=True, text=True)
            self.assertEqual(p.returncode, 2)
            p = subprocess.run(cli + ["scan", "/nonexistent.eml", "--audit-log", log],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            bad = os.path.join(d, "bad.json")
            wt(bad, json.dumps({"trusted_authserv": []}))
            p = subprocess.run(cli + ["scan", FIX, "--audit-log", os.path.join(d, "z"), "--config", bad],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
        finally:
            shutil.rmtree(d)


def evaluate():
    """Detection metrics over labeled fixtures (printed, also asserted)."""
    pos = {"phish", "spoof"}
    rows, tp, fn, fp, tn = [], [], [], [], []
    for name, exp in sorted(EXPECT.items()):
        if exp["label"] == "error":
            continue
        rep = run(rb(os.path.join(FIX, name)))
        flagged = rep["verdict"] in ("suspicious", "likely_malicious")
        if exp["label"] in pos:
            (tp if flagged else fn).append(name)
        else:
            (fp if flagged else tn).append(name)
        rows.append((name, exp["label"], rep["verdict"]))
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "rows": rows}


class TestDetectionEval(unittest.TestCase):
    def test_eval(self):
        m = evaluate()
        print("\nDETECTION EVAL: TP=%d FN=%d FP=%d TN=%d" % (
            len(m["tp"]), len(m["fn"]), len(m["fp"]), len(m["tn"])), file=sys.stderr)
        print("  FN: %s" % m["fn"], file=sys.stderr)
        print("  FP: %s" % m["fp"], file=sys.stderr)
        # Only the documented known-hard cases may be missed / false-flagged.
        known_fn = {n for n, e in EXPECT.items() if e["label"] != "legit" and "KNOWN" in e["note"]}
        known_fp = {n for n, e in EXPECT.items() if e["label"] == "legit" and "KNOWN" in e["note"]}
        self.assertTrue(set(m["fn"]) <= known_fn, m["fn"])
        self.assertTrue(set(m["fp"]) <= known_fp, m["fp"])

    def test_not_email_not_assessed(self):
        rep = run(rb(os.path.join(FIX, "E01_not_email.eml")))
        self.assertEqual(rep["verdict"], "not_assessed")
        rep = run(b"")
        self.assertEqual(rep["verdict"], "not_assessed")


HOLD = tempfile.mkdtemp(prefix="mgm-hold-")
import holdout_gen  # noqa: E402
holdout_gen.main(HOLD)
# Measured once with v0.1.0 frozen: TP=8 FN=5 FP=1 TN=8. FP H17 was a rule
# bug (exact vs org header.from) fixed in 0.1.1; the 5 FNs are documented
# residual risks and deliberately NOT tuned.
HOLDOUT_KNOWN_FN = {"H03_open_redirect.eml", "H04_qr_only.eml", "H05_html_in_zip.eml",
                    "H09_form_post.eml", "H13_legit_share_lure.eml"}


class TestHoldout(unittest.TestCase):
    def test_holdout(self):
        exp = json.loads(rt(os.path.join(HOLD, "expected.json")))
        tp, fn, fp, tn = [], [], [], []
        for n in sorted(exp):
            rep = run(rb(os.path.join(HOLD, n)))
            flag = rep["verdict"] in ("suspicious", "likely_malicious")
            if exp[n]["label"] != "legit":
                (tp if flag else fn).append(n)
            else:
                (fp if flag else tn).append(n)
        print("\nHOLDOUT EVAL: TP=%d FN=%d FP=%d TN=%d  FN=%s FP=%s" % (
            len(tp), len(fn), len(fp), len(tn), fn, fp), file=sys.stderr)
        self.assertTrue(set(fn) <= HOLDOUT_KNOWN_FN, fn)
        self.assertEqual(fp, [])


if __name__ == "__main__":
    try:
        unittest.main(verbosity=1)
    finally:
        shutil.rmtree(FIX, ignore_errors=True)
        shutil.rmtree(HOLD, ignore_errors=True)
