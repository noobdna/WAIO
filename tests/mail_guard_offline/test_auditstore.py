#!/usr/bin/env python3
"""tests/mail_guard_offline/test_auditstore.py -- integration-audit fixes
IA-1 (D-1 c: ports from PR #176), IA-2 (package imports), IA-6 (BOZE-chained
store: concurrency, truncation, crash windows, linear cost).

Temp dirs only, synthetic data only, no network. Run: python3 -I test_auditstore.py
"""

import json
import multiprocessing
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SECURITY = os.path.join(REPO, "security")
PKG = os.path.join(SECURITY, "mail_guard_offline")
CLI = [sys.executable, "-I", os.path.join(PKG, "mgo.py")]
sys.path.append(SECURITY)
from mail_guard_offline import auditstore as S  # noqa: E402
from mail_guard_offline import mgm_lib as L  # noqa: E402


class _NoNet(socket.socket):
    def __init__(self, *a, **k):
        raise AssertionError("network access attempted")


socket.socket = _NoNet


def _rb(path):
    with open(path, "rb") as fh:
        return fh.read()


def _rep(i, **extra):
    r = {"verdict": "review", "severity": "medium", "score": 3, "findings": [], "i": i}
    r.update(extra)
    return r


def _writer(log, n, tag):
    for i in range(n):
        S.append(log, _rep(i, w=tag))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="mgo-store-")
        self.log = os.path.join(self.d, "audit.jsonl")

    def tearDown(self):
        shutil.rmtree(self.d)


class TestStore(Base):
    def test_append_read_verify(self):
        for i in range(5):
            self.assertEqual(S.append(self.log, _rep(i))["seq"], i + 1)
        recs, errs = S.read(self.log)
        self.assertEqual(errs, [])
        self.assertEqual([r["report"]["i"] for r in recs], list(range(5)))
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3, 4, 5])
        with open(self.log) as fh:
            first = json.loads(fh.readline())
        self.assertEqual((first["actor"], first["action"]), ("mail_guard_offline", "scan"))
        self.assertEqual(first["detail"]["schema"], "mgo.v1")

    def test_empty_store_verifies(self):
        self.assertEqual(S.verify(self.log), (True, []))

    def test_concurrent_writers_keep_chain_intact(self):
        # v0.1 broke at seq 2 with 3 writers (integration audit IA-6).
        n_proc, n_each = 5, 40
        ctx = multiprocessing.get_context("spawn")
        procs = [ctx.Process(target=_writer, args=(self.log, n_each, t)) for t in range(n_proc)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(120)
            self.assertEqual(p.exitcode, 0)
        recs, errs = S.read(self.log)
        self.assertEqual(errs, [])
        self.assertEqual([r["seq"] for r in recs], list(range(1, n_proc * n_each + 1)))
        for t in range(n_proc):
            self.assertEqual(sorted(r["report"]["i"] for r in recs if r["report"]["w"] == t),
                             list(range(n_each)))

    def test_edited_report_detected(self):
        for i in range(3):
            S.append(self.log, _rep(i))
        rp = self.log + ".reports.jsonl"
        with open(rp) as fh:
            lines = fh.read().splitlines()
        lines[1] = lines[1].replace('"verdict":"review"', '"verdict":"no_issue_detected"')
        with open(rp, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        ok, errs = S.verify(self.log)
        self.assertFalse(ok)
        self.assertTrue(any("seq 2" in e for e in errs), errs)

    def test_truncated_chain_detected_and_append_refused(self):
        for i in range(3):
            S.append(self.log, _rep(i))
        with open(self.log, "rb") as fh:
            data = fh.read()
        with open(self.log, "wb") as fh:
            fh.write(data[:data.rstrip(b"\n").rfind(b"\n") + 1])     # drop last line
        self.assertFalse(S.verify(self.log)[0])
        with self.assertRaises(S.StoreError):
            S.append(self.log, _rep(9))

    def test_truncated_reports_detected_and_append_refused(self):
        for i in range(3):
            S.append(self.log, _rep(i))
        rp = self.log + ".reports.jsonl"
        with open(rp, "rb") as fh:
            data = fh.read()
        with open(rp, "wb") as fh:
            fh.write(data[:data.rstrip(b"\n").rfind(b"\n") + 1])
        self.assertFalse(S.verify(self.log)[0])
        with self.assertRaises(S.StoreError):
            S.append(self.log, _rep(9))

    def test_unchained_report_line_refused(self):
        # crash after writing the report but before chaining it, or an
        # injected line: never chained onto, verify reports it.
        S.append(self.log, _rep(0))
        with open(self.log + ".reports.jsonl", "a") as fh:
            fh.write('{"verdict":"no_issue_detected"}\n')
        self.assertFalse(S.verify(self.log)[0])
        with self.assertRaises(S.StoreError):
            S.append(self.log, _rep(1))

    def test_crash_after_chaining_rolls_forward(self):
        # the one benign crash window: report + chain written, reports
        # checkpoint not yet updated.
        S.append(self.log, _rep(0))
        rcp = self.log + ".reports.checkpoint"
        with open(rcp) as fh:
            before = fh.read()
        S.append(self.log, _rep(1))
        with open(rcp, "w") as fh:
            fh.write(before)
        self.assertEqual(S.append(self.log, _rep(2))["seq"], 3)
        recs, errs = S.read(self.log)
        self.assertEqual(errs, [])
        self.assertEqual([r["report"]["i"] for r in recs], [0, 1, 2])

    def test_missing_reports_checkpoint_refused(self):
        S.append(self.log, _rep(0))
        os.remove(self.log + ".reports.checkpoint")
        self.assertFalse(S.verify(self.log)[0])
        with self.assertRaises(S.StoreError):
            S.append(self.log, _rep(1))

    def test_append_cost_does_not_grow_with_log(self):
        # v0.1 re-read the whole log per append (850 msgs: 11.5x the time of
        # 170). Time a 200-append batch on an empty log and on a log already
        # holding 2,000 records; allow a generous 3x for noise.
        big = {"verdict": "review", "severity": "medium", "score": 3,
               "findings": [{"id": "x", "evidence": {"pad": "y" * 2000}}]}

        def batch(n):
            t = time.perf_counter()
            for _ in range(n):
                S.append(self.log, big)
            return time.perf_counter() - t
        t_small = batch(200)
        batch(1800)
        t_large = batch(200)
        self.assertLess(t_large, 3 * t_small + 0.5, (t_small, t_large))
        self.assertEqual(S.verify(self.log), (True, []))


class TestCLI(Base):
    def _fixtures(self):
        src = os.path.join(self.d, "in")
        os.mkdir(src)
        for n in ("a", "b", "c"):
            with open(os.path.join(src, n + ".eml"), "w") as fh:
                fh.write("From: a@example.com\nTo: b@example.org\nSubject: s\n"
                         "Date: Thu, 03 Dec 2026 01:00:00 +0000\nMessage-ID: <%s@example.com>\n\nhi\n" % n)
        return src

    def test_parallel_cli_scans(self):
        src = self._fixtures()
        procs = [subprocess.Popen(CLI + ["scan", src, "--audit-log", self.log, "--quiet"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(3)]
        for p in procs:
            _, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err)
        p = subprocess.run(CLI + ["verify", "--audit-log", self.log], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("9 records", p.stdout)

    def test_legacy_flag_reads_v01_log_read_only(self):
        legacy = os.path.join(self.d, "old.jsonl")
        shutil.copy(os.path.join(PKG, "samples", "legacy-v01-audit-sample.jsonl"), legacy)
        before = _rb(legacy)
        p = subprocess.run(CLI + ["verify", "--audit-log", legacy, "--legacy"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("legacy v0.1", p.stdout)
        p = subprocess.run(CLI + ["list", "--audit-log", legacy, "--legacy"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(_rb(legacy), before)
        self.assertEqual(sorted(os.listdir(self.d)), ["old.jsonl"])
        # without --legacy the old format is not mistaken for a valid store
        p = subprocess.run(CLI + ["verify", "--audit-log", legacy], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    def test_store_files_stay_out_of_input_dir(self):
        src = self._fixtures()
        p = subprocess.run(CLI + ["scan", src, "--audit-log", os.path.join(src, "x.jsonl")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 3)
        self.assertEqual(sorted(os.listdir(src)), ["a.eml", "b.eml", "c.eml"])


class TestImports(Base):
    def test_generic_module_names_do_not_shadow(self):
        # IA-2: a stray dkim.py / spf.py first on sys.path must not replace
        # the package's own modules, and the package must not expose bare
        # top-level names.
        for name in ("dkim", "spf", "dmarc", "transport", "intel", "mgm_lib"):
            with open(os.path.join(self.d, name + ".py"), "w") as fh:
                fh.write("raise SystemExit('shadowed: %s')\n" % name)
        code = ("import sys; sys.path.insert(0, %r); sys.path.append(%r)\n"
                "from mail_guard_offline import intel, dkim, spf, dmarc, transport, mgm_lib\n"
                "import mail_guard_offline.pkiutil\n"
                "print(intel.__name__, dkim.__file__)\n" % (self.d, SECURITY))
        p = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("mail_guard_offline.intel", p.stdout)
        self.assertIn(os.path.join(PKG, "dkim.py"), p.stdout)

    def test_pqc_and_cli_do_not_insert_into_sys_path(self):
        code = ("import sys; before = list(sys.path); sys.path.insert(0, %r)\n"
                "import pqc_lib\n"
                "extra = [p for p in sys.path if p not in before]\n"
                "print(sys.path.index(%r) > sys.path.index(before[-1]) if before else True)\n"
                % (os.path.join(SECURITY, "pqc_readiness"), SECURITY))
        p = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), "True")
        for root, _, files in os.walk(PKG):
            for n in files:
                if n.endswith(".py"):
                    with open(os.path.join(root, n)) as fh:
                        self.assertNotIn("sys.path.insert", fh.read(), n)

    def test_no_duplicate_module_names_across_security(self):
        # CI guard from the decision package (IA-1): no other security/
        # module may reuse this package's module names at top level.
        ours = {n[:-3] for n in os.listdir(PKG) if n.endswith(".py") and n != "__init__.py"}
        clash = []
        for root, dirs, files in os.walk(SECURITY):
            dirs[:] = [x for x in dirs if x not in ("state", "__pycache__")]
            if os.path.abspath(root) == os.path.abspath(PKG):
                continue
            clash += [os.path.join(root, n) for n in files if n.endswith(".py") and n[:-3] in ours]
        self.assertEqual(clash, [])


# --------------------------------------------- ports from PR #176 (D-1 c)
R_HDR = ("Received: from mx.example.com (mx.example.com [198.51.100.7]) by mx.cloudflare.net "
         "with ESMTPS id 1; Thu, 03 Dec 2026 01:00:05 +0000\n"
         "From: Sender <a@example.com>\nTo: b@example.org\nSubject: t\n"
         "Date: Thu, 03 Dec 2026 01:00:00 +0000\nMessage-ID: <1@example.com>\n")


def ids(rep):
    return {f["id"] for f in rep["findings"]}


class TestPR176Ports(unittest.TestCase):
    def test_emlx_wrapper_stripped(self):
        # The wrapper is removed for .emlx FILES (read_message); analyze_bytes
        # itself no longer strips anything (review finding B-2).
        msg = (R_HDR + "\nhello\n").encode()
        emlx = str(len(msg)).encode() + b"\n" + msg + b'<?xml version="1.0"?><plist><dict/></plist>\n'
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "1.emlx")
            with open(p, "wb") as fh:
                fh.write(emlx)
            self.assertEqual(L.read_message(p), msg)
            a, b = L.analyze_bytes(msg), L.analyze_file(p)
        finally:
            shutil.rmtree(d)
        self.assertNotIn("not_an_email", ids(b))
        self.assertEqual((a["verdict"], sorted(ids(a))), (b["verdict"], sorted(ids(b))))
        self.assertEqual(L.strip_emlx(msg), msg)                 # plain .eml untouched

    def test_emlx_picked_up_by_cli_dir_scan(self):
        d = tempfile.mkdtemp()
        try:
            src = os.path.join(d, "in")
            os.mkdir(src)
            msg = (R_HDR + "\nhello\n").encode()
            with open(os.path.join(src, "1.emlx"), "wb") as fh:
                fh.write(str(len(msg)).encode() + b"\n" + msg + b"<plist/>\n")
            p = subprocess.run(CLI + ["scan", src, "--audit-log", os.path.join(d, "a.jsonl")],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("1.emlx", p.stdout)
        finally:
            shutil.rmtree(d)

    def _fwd(self, rp, received_by="mx.cloudflare.net"):
        raw = R_HDR.replace("by mx.cloudflare.net", "by " + received_by)
        raw = "Return-Path: <%s>\nX-Forwarded-For: alias@example.org owner@example.net\n" \
              "X-Forwarded-To: owner@example.net\n" % rp + raw + "\nhi\n"
        return L.analyze_bytes(raw.encode())

    def test_srs_forwarding_recorded_not_scored(self):
        r = self._fwd("SRS0=abcd=XY=example.com=a@relay.example.net")
        fwd = r["details"]["forwarding"]
        self.assertEqual((fwd["cloudflare_email_routing"], fwd["srs_return_path"]), (True, True))
        self.assertEqual(fwd["received_alias"], "alias@example.org")
        self.assertEqual(fwd["forwarded_to"], "owner@example.net")
        self.assertIn("return_path_srs_forwarded", ids(r))
        self.assertNotIn("return_path_misaligned", ids(r))

    def test_srs_without_cloudflare_routing_still_scored(self):
        # a sender-chosen "SRS0=" envelope without our forwarder in the path
        # must not buy a pass (stricter than #176).
        r = self._fwd("SRS0=abcd=XY=example.com=a@relay.example.net", received_by="mx.other.example")
        self.assertIn("return_path_misaligned", ids(r))

    def test_forwarding_addresses_redacted(self):
        r = L.redact_report(self._fwd("SRS0=x=XY=example.com=a@relay.example.net"))
        s = json.dumps(r["details"]["forwarding"])
        self.assertNotIn("alias@", s)
        self.assertNotIn("owner@", s)

    def test_userinfo_tricks_from_176(self):
        # #176 R1: backslash, '?' and '#' before '@' are not userinfo, and a
        # multi-'@' authority resolves to the host after the LAST '@'.
        for url, host in (("https://evil.test\\@good.example/", "evil.test"),
                          ("https://evil.test?@good.example/", "evil.test"),
                          ("https://evil.test#@good.example/", "evil.test"),
                          ("https://good.example@x@evil.test/", "evil.test")):
            body = '<a href="%s">click</a>' % url
            raw = (R_HDR + "Content-Type: text/html\n\n" + body + "\n").encode()
            hosts = [u.get("host") for u in L.analyze_bytes(raw)["details"]["urls"]]
            self.assertIn(host, hosts, (url, hosts))

    def test_forged_pass_not_trusted_from_176(self):
        # #176 R7: an A-R from a foreign authserv-id claiming pass is ignored.
        raw = ("Authentication-Results: evil.test; spf=pass; dkim=pass header.d=example.com; dmarc=pass\n"
               + R_HDR + "\nhi\n").encode()
        r = L.analyze_bytes(raw)
        self.assertNotEqual(r["details"]["auth"]["dmarc"], "pass")
        self.assertIn("evil.test", r["details"]["auth"]["untrusted_ar_ignored"])

    def test_risky_attachment_names_from_176(self):
        for fname in ("invoice.exe.", "invoice.scr ", "report.pdf.exe"):
            raw = (R_HDR + 'Content-Type: multipart/mixed; boundary="B"\n\n--B\nContent-Type: text/plain\n\nhi\n'
                   '--B\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="%s"\n'
                   'Content-Transfer-Encoding: base64\n\nTVo=\n--B--\n' % fname).encode()
            found = ids(L.analyze_bytes(raw)) & {"attachment_dangerous", "attachment_double_extension"}
            self.assertTrue(found, fname)


# ------------------------------------- review findings B-1 / B-2 (PR #244)
# Each test first reproduces the defect exactly as it was found in the final
# review of 31d22f2, then pins the fixed behaviour. No detection rule is
# relaxed: B-1 only narrows when the SRS exemption applies, B-2 only narrows
# when the .emlx wrapper is removed.
B_CFG = {"allow_documentation_ips": True, "protected_domains": ["example.com"]}
B_TOP = ("Return-Path: <%s>\n"
         "Received: from mx.evil.test (mx.evil.test [198.51.100.5]) by inbound.receiver.example "
         "with ESMTPS id 9; Thu, 03 Dec 2026 01:00:09 +0000\n")
B_FORGED_CF_RCV = ("Received: from relay.evil.test (relay.evil.test [198.51.100.6]) by mx.cloudflare.net "
                   "with ESMTPS id 8; Thu, 03 Dec 2026 01:00:05 +0000\n")
B_REST = ("From: Billing <billing@evil.test>\nTo: b@example.org\nSubject: invoice\n"
          "Date: Thu, 03 Dec 2026 01:00:00 +0000\nMessage-ID: <1@evil.test>\n\nPay here.\n")
B_PLAIN_RP = "bounce@other.test"
B_SRS_RP = "SRS0=ab=XY=evil.test=billing@other.test"


def _b(raw, cfg=B_CFG):
    return L.analyze_bytes(raw.encode() if isinstance(raw, str) else raw, cfg)


class TestReviewB1ForgedForwarding(unittest.TestCase):
    """B-1: the SRS exemption trusted Cloudflare names in ANY header, so one
    forged 'by mx.cloudflare.net' line below the boundary turned
    suspicious (7) into review (4)."""

    def test_B1_reproduction_forged_cf_received_below_boundary(self):
        baseline = _b(B_TOP % B_PLAIN_RP + B_REST)
        attack = _b(B_TOP % B_SRS_RP + B_FORGED_CF_RCV + B_REST)
        self.assertEqual(baseline["verdict"], "suspicious")
        # defect: attack was verdict=review score=4 with return_path_srs_forwarded
        self.assertEqual(attack["verdict"], baseline["verdict"])
        self.assertGreaterEqual(attack["score"], baseline["score"])
        self.assertIn("return_path_misaligned", ids(attack))
        self.assertNotIn("return_path_srs_forwarded", ids(attack))
        fwd = attack["details"]["forwarding"]
        self.assertFalse(fwd["cloudflare_email_routing"])
        self.assertTrue(fwd["cloudflare_routing_claimed_untrusted"])
        self.assertTrue(fwd["srs_return_path"])

    def test_B1_reproduction_forged_cf_auth_results(self):
        attack = _b(B_TOP % B_SRS_RP + "Authentication-Results: mx.cloudflare.net; spf=none\n" + B_REST)
        self.assertIn("return_path_misaligned", ids(attack))
        self.assertNotIn("return_path_srs_forwarded", ids(attack))
        self.assertFalse(attack["details"]["forwarding"]["cloudflare_email_routing"])
        self.assertIn("forged_auth_results", ids(attack))      # existing rule still fires

    def test_B1_srs_alone_never_exempts(self):
        r = _b(B_TOP % B_SRS_RP + B_REST)
        self.assertIn("return_path_misaligned", ids(r))
        self.assertFalse(r["details"]["forwarding"]["cloudflare_routing_claimed_untrusted"])

    def test_B1_trusted_cloudflare_hop_still_exempts(self):
        # the intended case keeps working: our own top hop is Cloudflare
        top = ("Return-Path: <%s>\n"
               "Received: from mx.evil.test (mx.evil.test [198.51.100.5]) by mx.cloudflare.net "
               "with ESMTPS id 9; Thu, 03 Dec 2026 01:00:09 +0000\n") % B_SRS_RP
        r = _b(top + B_REST)
        self.assertIn("return_path_srs_forwarded", ids(r))
        self.assertNotIn("return_path_misaligned", ids(r))
        self.assertTrue(r["details"]["forwarding"]["cloudflare_email_routing"])

    def test_B1_cloudflare_hop_below_a_foreign_hop_is_not_trusted(self):
        # A real forwarding chain whose top hop is a receiver we do not trust
        # (e.g. a mailbox provider not in trusted_receiver_suffixes) gets no
        # exemption: conservative until the trust config names that hop.
        # The default trust config is NOT changed here.
        top = ("Return-Path: <%s>\n"
               "Received: from mx.cloudflare.net (mx.cloudflare.net [198.51.100.9]) by mx.mailbox.example "
               "with ESMTPS id 10; Thu, 03 Dec 2026 01:00:10 +0000\n") % B_SRS_RP
        r = _b(top + B_FORGED_CF_RCV + B_REST)
        self.assertIn("return_path_misaligned", ids(r))
        self.assertEqual(L.DEFAULT_CONFIG["trusted_receiver_suffixes"], ["cloudflare.net", "mx.cloudflare.net"])
        self.assertEqual(L.DEFAULT_CONFIG["trusted_authserv_ids"], ["mx.cloudflare.net"])

    def test_B1_baseline_unchanged(self):
        # values measured on 31d22f2 (before the fix) for the non-forwarded
        # message: the fix must not move them
        r = _b(B_TOP % B_PLAIN_RP + B_REST)
        self.assertEqual((r["verdict"], r["score"]), ("suspicious", 7))
        rp = [f for f in r["findings"] if f["id"] == "return_path_misaligned"]
        self.assertEqual([f["severity"] for f in rp], ["medium"])


class TestReviewB2EmlxOnlyForEmlx(unittest.TestCase):
    """B-2: strip_emlx ran on every input, so a plain .eml whose first line
    is digits was truncated and its verdict changed."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.msg = (B_TOP % B_PLAIN_RP + B_REST).encode()
        self.raw = b"60\n" + self.msg                       # digits first line, .eml

    def tearDown(self):
        shutil.rmtree(self.d)

    def _write(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def test_B2_reproduction_eml_is_analyzed_as_stored(self):
        truncated = L.analyze_bytes(L.strip_emlx(self.raw), B_CFG)  # what the defect did
        rep = L.analyze_file(self._write("x.eml", self.raw), B_CFG)
        as_stored = L.analyze_bytes(self.raw, B_CFG)
        self.assertEqual(L.read_message(os.path.join(self.d, "x.eml")), self.raw)
        self.assertEqual((rep["verdict"], sorted(ids(rep))), (as_stored["verdict"], sorted(ids(as_stored))))
        self.assertNotEqual(sorted(ids(rep)), sorted(ids(truncated)))
        self.assertNotEqual(rep["verdict"], "no_issue_detected")

    def test_B2_analyze_bytes_never_strips(self):
        r = L.analyze_bytes(self.raw, B_CFG)
        self.assertEqual(r["size"], len(self.raw))
        self.assertEqual(r["sha256"], L.sha256_hex(self.raw))
        self.assertNotEqual(sorted(ids(r)), sorted(ids(L.analyze_bytes(L.strip_emlx(self.raw), B_CFG))))

    def test_B2_emlx_file_still_unwrapped(self):
        emlx = str(len(self.msg)).encode() + b"\n" + self.msg + b"<plist/>\n"
        p = self._write("x.emlx", emlx)
        self.assertEqual(L.read_message(p), self.msg)
        a, b = L.analyze_bytes(self.msg, B_CFG), L.analyze_file(p, B_CFG)
        self.assertEqual((a["verdict"], sorted(ids(a))), (b["verdict"], sorted(ids(b))))

    def test_B2_count_larger_than_data_is_not_a_wrapper(self):
        self.assertEqual(L.strip_emlx(b"999999\nshort\n"), b"999999\nshort\n")

    def test_B2_cli_scan_keeps_digits_first_eml_intact(self):
        src = os.path.join(self.d, "in")
        os.mkdir(src)
        with open(os.path.join(src, "x.eml"), "wb") as fh:
            fh.write(self.raw)
        log = os.path.join(self.d, "a.jsonl")
        for extra in ([], ["--intel"]):
            p = subprocess.run(CLI + ["scan", src, "--audit-log", log, "--quiet"] + extra,
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
        recs, errs = S.read(log)
        self.assertEqual(errs, [])
        self.assertEqual([r["report"]["size"] for r in recs], [len(self.raw), len(self.raw)])


if __name__ == "__main__":
    unittest.main(verbosity=1)
