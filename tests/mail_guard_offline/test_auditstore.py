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
        msg = (R_HDR + "\nhello\n").encode()
        emlx = str(len(msg)).encode() + b"\n" + msg + b'<?xml version="1.0"?><plist><dict/></plist>\n'
        a, b = L.analyze_bytes(msg), L.analyze_bytes(emlx)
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


if __name__ == "__main__":
    unittest.main(verbosity=1)
