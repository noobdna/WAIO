#!/usr/bin/env python3
"""PQC readiness tests (WAIO-MASTER-001 phase 3).

Hermetic: keys and certificates are generated in temp dirs with ssh-keygen /
openssl; the real ~/.ssh and /etc/ssh are never read by these tests. The
optional TLS probe runs on 127.0.0.1 only.
"""

import builtins
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PKG = os.path.join(REPO, "security", "pqc_readiness")
sys.path.insert(0, PKG)
import pqc_lib as P  # noqa: E402

T = tempfile.mkdtemp(prefix="pqc-test-")
SSH = os.path.join(T, "ssh")
ETC = os.path.join(T, "etc")
os.makedirs(SSH)
os.makedirs(ETC)


def sh(*a):
    subprocess.run(a, check=True, capture_output=True, cwd=T)


for name, args in (("id_rsa1024", ["-t", "rsa", "-b", "1024"]), ("id_ed", ["-t", "ed25519"]),
                   ("id_ecdsa", ["-t", "ecdsa", "-b", "256"]), ("id_rsa3072", ["-t", "rsa", "-b", "3072"])):
    sh("ssh-keygen", "-q", "-N", "", "-C", "secret-comment@host", "-f", os.path.join(SSH, name), *args)
for name, args in (("ssh_host_ed25519_key", ["-t", "ed25519"]), ("ssh_host_rsa_key", ["-t", "rsa", "-b", "1024"])):
    sh("ssh-keygen", "-q", "-N", "", "-f", os.path.join(ETC, name), *args)
with open(os.path.join(SSH, "authorized_keys"), "w") as fh:
    with open(os.path.join(SSH, "id_rsa1024.pub")) as k:
        fh.write('from="192.0.2.1",restrict ' + k.read())
    with open(os.path.join(SSH, "id_ed.pub")) as k:
        fh.write(k.read())
with open(os.path.join(SSH, "known_hosts"), "w") as fh:
    fh.write("h1 ssh-ed25519 AAAA\nh2 ssh-rsa AAAA\nh3 ssh-ed25519 AAAA\n")
with open(os.path.join(ETC, "sshd_config"), "w") as fh:
    fh.write("KexAlgorithms diffie-hellman-group1-sha1,sntrup761x25519-sha512@openssh.com\n"
             "Ciphers aes256-gcm@openssh.com,3des-cbc\nMACs hmac-md5\n")
CNF = os.path.join(T, "o.cnf")
with open(CNF, "w") as fh:
    fh.write("[req]\ndistinguished_name=dn\n[dn]\n")
sh("openssl", "req", "-x509", "-newkey", "rsa:1024", "-sha1", "-nodes", "-keyout", "w.key", "-out", "weak.pem",
   "-subj", "/CN=weak", "-days", "10", "-config", CNF)
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
   "-keyout", "g.key", "-out", "good.pem", "-subj", "/CN=good", "-days", "400", "-config", CNF)


def inventory(**kw):
    return P.build_inventory(SSH, [os.path.join(ETC, "sshd_config")], os.path.join(ETC, "*.pub"),
                             [os.path.join(T, "*.pem")], **kw)


class TestClassify(unittest.TestCase):
    def test_table(self):
        cases = {
            "sntrup761x25519-sha512@openssh.com": P.Q_HYBRID, "mlkem768x25519-sha256": P.Q_HYBRID,
            "X25519MLKEM768": P.Q_HYBRID, "ML-KEM-768": P.Q_PQ, "ML-DSA-65": P.Q_PQ, "SLH-DSA-SHA2-128s": P.Q_PQ,
            "curve25519-sha256": P.Q_VULN, "ecdh-sha2-nistp256": P.Q_VULN, "ssh-ed25519": P.Q_VULN,
            "rsa-sha2-512": P.Q_VULN, "diffie-hellman-group14-sha256": P.Q_VULN,
            "diffie-hellman-group1-sha1": P.Q_WEAK, "diffie-hellman-group-exchange-sha1": P.Q_WEAK,
            "ssh-dss": P.Q_WEAK, "hmac-md5": P.Q_WEAK, "hmac-sha1": P.Q_WEAK, "3des-cbc": P.Q_WEAK,
            "aes256-gcm@openssh.com": P.Q_SYM, "chacha20-poly1305@openssh.com": P.Q_SYM,
            "aes128-ctr": P.Q_SYM_REDUCED, "hmac-sha2-256": P.Q_SYM, "": "unknown",
            "LibreSSL 3.3.6": "unknown",
        }
        for alg, want in cases.items():
            self.assertEqual(P.classify(alg), want, alg)
        self.assertEqual(P.classify("ssh-rsa", bits=1024), P.Q_WEAK)
        self.assertEqual(P.classify("ssh-rsa", bits=3072), P.Q_VULN)


class TestCollectors(unittest.TestCase):
    def test_never_reads_private_keys(self):
        real_open = builtins.open

        def guarded(path, *a, **k):
            p = str(path)
            if p.startswith(SSH) and not (p.endswith(".pub") or p.endswith("authorized_keys") or p.endswith("known_hosts")):
                raise AssertionError("private material opened: " + p)
            return real_open(path, *a, **k)
        builtins.open = guarded
        try:
            items = P.collect_user_ssh(SSH)
        finally:
            builtins.open = real_open
        self.assertNotIn("secret-comment", json.dumps(items))
        algs = sorted((i["algorithm"], i.get("bits")) for i in items if i["asset"].startswith("user key"))
        self.assertIn(("ssh-rsa", 1024), algs)
        self.assertIn(("ssh-ed25519", 256), algs)
        ak = [i for i in items if i["asset"].startswith("authorized_keys")]
        self.assertEqual([(i["algorithm"], i["bits"], i["restricted"]) for i in ak],
                         [("ssh-rsa", 1024, True), ("ssh-ed25519", None, False)])
        kh = {i["algorithm"]: i["asset"] for i in items if i["asset"].startswith("known_hosts")}
        self.assertEqual(kh["ssh-ed25519"], "known_hosts (2 entries)")

    def test_sshd(self):
        items, directives = P.collect_sshd([os.path.join(ETC, "sshd_config")], os.path.join(ETC, "*.pub"))
        algs = {i["algorithm"] for i in items}
        self.assertTrue({"diffie-hellman-group1-sha1", "3des-cbc", "hmac-md5", "ssh-ed25519", "ssh-rsa"} <= algs)

    def test_certs(self):
        items = P.collect_certs([os.path.join(T, "*.pem")])
        by = {i["asset"].split("#")[0]: i for i in items}
        weak = {f["id"] for f in by["certificate weak.pem"]["cert_findings"]}
        self.assertTrue({"cert_weak_signature_hash", "cert_rsa_lt_2048", "cert_expiring"} <= weak, weak)
        good = {f["id"] for f in by["certificate good.pem"]["cert_findings"]}
        self.assertEqual(good, {"cert_quantum_vulnerable"})
        later = datetime.now(timezone.utc) + timedelta(days=500)
        exp = P.collect_certs([os.path.join(T, "good.pem")], now=later)[0]
        self.assertTrue(exp["expired"])
        self.assertIn("cert_expired", {f["id"] for f in exp["cert_findings"]})

    def test_dkim_from_snapshot(self):
        snap = {"txt": {"s1._domainkey.d.test": ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]}}
        items = P.collect_dkim(snap, "d.test", ["s1", "missing"])
        self.assertEqual([(i["algorithm"], i["bits"]) for i in items], [("ed25519", None)])


class TestAssess(unittest.TestCase):
    def test_assess_and_score(self):
        inv = inventory()
        items, findings, agility, summary = P.assess(inv)
        weak_assets = {f["asset"] for f in findings if f["id"] == "weak_algorithm"}
        self.assertIn("user key id_rsa1024.pub", weak_assets)
        self.assertIn("ssh host key ssh_host_rsa_key.pub", weak_assets)
        self.assertTrue(any("sshd_config" in a for a in weak_assets))
        self.assertFalse(any(a == "ssh client supports" for a in weak_assets),
                         "capability lists must not be reported as in-use weaknesses")
        self.assertTrue(0 <= summary["quantum_migration_risk_score"] <= 100)
        self.assertIn("ssh", agility)
        self.assertIn("sntrup761x25519-sha512@openssh.com", agility["ssh"]["hybrid_kex_available"])

    def test_score_monotonic(self):
        mk = lambda st: [{"asset": "x", "role": "key_exchange", "quantum_status": st}]
        s = [P.score(mk(st), {})["quantum_migration_risk_score"] for st in
             (P.Q_PQ, P.Q_HYBRID, P.Q_VULN, P.Q_WEAK)]
        self.assertEqual(s, sorted(s))
        self.assertEqual(s[0], 0)
        self.assertEqual(s[-1], 100)
        self.assertEqual(P.score([], {"ssh": {"needs_upgrade_for_mlkem": True}})["quantum_migration_risk_score"], 10)

    def test_roadmap(self):
        items, findings, agility, summary = P.assess(inventory())
        md = P.roadmap_md(items, findings, agility, summary)
        self.assertIn("Nothing below has been applied", md)
        self.assertIn("id_rsa1024.pub", md)
        self.assertIn("Phase 1", md)


class TestCLI(unittest.TestCase):
    def cli(self, *a):
        return subprocess.run([sys.executable, "-I", os.path.join(PKG, "pqc.py")] + list(a),
                              capture_output=True, text=True)

    def test_flow_and_no_overwrite(self):
        d = tempfile.mkdtemp()
        try:
            inv = os.path.join(d, "inv.json")
            p = self.cli("inventory", "--out", inv, "--ssh-dir", SSH, "--sshd-config", os.path.join(ETC, "sshd_config"),
                         "--hostkey-glob", os.path.join(ETC, "*.pub"), "--cert", os.path.join(T, "*.pem"))
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(oct(os.stat(inv).st_mode & 0o777), "0o600")
            self.assertEqual(self.cli("inventory", "--out", inv, "--ssh-dir", SSH).returncode, 3)
            p = self.cli("assess", "--inventory", inv, "--out", os.path.join(d, "a.json"))
            self.assertEqual(p.returncode, 4)  # weak items present
            p = self.cli("roadmap", "--inventory", inv)
            self.assertIn("Quantum Migration Roadmap", p.stdout)
            p = self.cli("certs", os.path.join(T, "weak.pem"))
            self.assertEqual(p.returncode, 4)
            p = self.cli("certs", os.path.join(T, "good.pem"))
            self.assertEqual(p.returncode, 0, p.stdout)
            self.assertEqual(self.cli("certs", os.path.join(d, "none*.pem")).returncode, 1)
        finally:
            shutil.rmtree(d)


class TestProbe(unittest.TestCase):
    def test_loopback_pq_tls_probe(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        d = tempfile.mkdtemp()
        try:
            r = P.probe_node_pq_tls(node, d)
        finally:
            shutil.rmtree(d)
        print("\nPQ TLS loopback probe (node): %s" % r, file=sys.stderr)
        self.assertIn(r, ("VERIFIED", "NOT_SUPPORTED", "INCONCLUSIVE"))
        libs = P.collect_tls_libs(False)
        nodeitem = [i for i in libs if i["asset"] == "node runtime"][0]
        if nodeitem["pq_capable"]:
            self.assertEqual(r, "VERIFIED")


class TestIntegrationAuditFixes(unittest.TestCase):
    """Integration audit IA-4 (version parsing) and IA-6 (probe timeout)."""

    def test_tls_lib_version_parsing(self):
        cases = [("LibreSSL 3.3.6", False), ("OpenSSL 3.0.13 30 Jan 2024", False),
                 ("OpenSSL 3.4.1 11 Feb 2025", False), ("OpenSSL 3.5.0 8 Apr 2025", True),
                 ("OpenSSL 3.6.0 1 Oct 2025", True), ("OpenSSL 3.10.1 1 Jan 2030", True),
                 ("OpenSSL 4.0.0 1 Jan 2031", True), ("", False), ("BoringSSL", False)]
        for v, want in cases:
            got, note = P.tls_lib_pq_capable(v)
            self.assertIs(got, want, v)
            self.assertTrue(note, v)
        self.assertIn("UNVERIFIED", P.tls_lib_pq_capable("LibreSSL 4.1.0")[1])

    def test_probe_timeout_is_inconclusive_not_a_crash(self):
        if not shutil.which("openssl") or not os.path.exists("/usr/bin/openssl"):
            self.skipTest("openssl not available")
        d = tempfile.mkdtemp(dir=T)
        fake = os.path.join(d, "node")
        with open(fake, "w") as fh:
            fh.write("#!/bin/sh\nsleep 5\n")
        os.chmod(fake, 0o700)
        old = P.PROBE_TIMEOUT
        P.PROBE_TIMEOUT = 0.5
        try:
            self.assertEqual(P.probe_node_pq_tls(fake, d), "INCONCLUSIVE")
        finally:
            P.PROBE_TIMEOUT = old


class TestReviewFixesPR243(unittest.TestCase):
    """Regression tests for the PR #243 review (findings 3, 4, 9)."""

    def test_R3_pq_signature_families_are_not_dsa(self):
        from mail_guard_offline import pkiutil
        self.assertEqual(pkiutil.key_family("ML-DSA-65"), "ml-dsa")
        self.assertEqual(pkiutil.key_family("SLH-DSA-SHA2-128s"), "slh-dsa")
        self.assertEqual(pkiutil.key_family("DSA"), "dsa")
        info = {"family": "ml-dsa", "expired": False, "days_left": 300, "key_bits": None,
                "signature_algorithm": "ML-DSA-65"}
        self.assertEqual(pkiutil.cert_findings(info), [])

    def test_R4_ecdsa_certificate_counts_as_quantum_vulnerable(self):
        self.assertEqual(P.classify("id-ecPublicKey"), P.Q_VULN)
        items = P.collect_certs([os.path.join(T, "good.pem")])
        self.assertEqual(items[0]["algorithm"], "id-ecPublicKey")
        assessed, _, _, _ = P.assess({"items": items})
        self.assertEqual(assessed[0]["quantum_status"], P.Q_VULN)

    def test_R9_sshd_hostkey_paths_are_not_algorithms_and_macs_are_macs(self):
        cfg = os.path.join(T, "sshd_r9")
        with open(cfg, "w") as fh:
            fh.write("HostKey /etc/ssh/ssh_host_rsa_key\nMACs hmac-sha2-256\n"
                     "HostKeyAlgorithms ssh-ed25519\nKexAlgorithms curve25519-sha256\n")
        items, directives = P.collect_sshd([cfg], os.path.join(T, "none-*.pub"))
        self.assertFalse([i for i in items if "/" in i["algorithm"]])
        self.assertEqual(directives["hostkey"], ["/etc/ssh/ssh_host_rsa_key"])
        roles = {i["algorithm"]: i["role"] for i in items}
        self.assertEqual(roles, {"hmac-sha2-256": "mac", "ssh-ed25519": "signature",
                                 "curve25519-sha256": "key_exchange"})


if __name__ == "__main__":
    try:
        unittest.main(verbosity=1)
    finally:
        shutil.rmtree(T, ignore_errors=True)
