"""WAIO QUANTUM-READY SECURITY: PQC readiness monitor (read-only).

Collects a cryptographic inventory from the local host (SSH client/server
algorithms, host/user/authorized key types, TLS library capabilities,
X.509 certificates you point it at, DKIM keys from a DNS snapshot), then
classifies every item, detects weak algorithms, scores quantum-migration
risk and renders a roadmap.

It NEVER changes any configuration, never reads private key files (only
*.pub, authorized_keys and known_hosts), never stores key comments, and
only touches the network on loopback (optional TLS capability probe).
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

# Shared parsers come from the mail_guard_offline package. security/ is
# APPENDED to sys.path (never inserted), so nothing there can shadow an
# installed module, and the identity check refuses a same-named package.
_SECURITY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SECURITY not in sys.path:
    sys.path.append(_SECURITY)
import mail_guard_offline  # noqa: E402

if os.path.dirname(os.path.dirname(os.path.abspath(mail_guard_offline.__file__))) != _SECURITY:
    raise ImportError("mail_guard_offline resolved outside this repository: %s" % mail_guard_offline.__file__)
from mail_guard_offline import pkiutil  # noqa: E402

VERSION = "0.2.0"

# --------------------------------------------------------- classification

# quantum status of an algorithm name (lower-cased, matched by rules below)
Q_PQ = "pq"                    # standardized PQ (ML-KEM / ML-DSA / SLH-DSA)
Q_HYBRID = "hybrid_pq"         # classical + PQ combined
Q_VULN = "quantum_vulnerable"  # RSA / ECC / DH: broken by Shor
Q_SYM = "symmetric_ok"         # symmetric / hash, adequate size
Q_SYM_REDUCED = "symmetric_reduced"  # 128-bit-class; Grover halves margin
Q_WEAK = "weak_classical"      # already weak without quantum computers


def classify(alg, kind=None, bits=None):
    a = (alg or "").lower()
    if not a:
        return "unknown"
    if re.search(r"mlkem|ml-kem|kyber", a) and re.search(r"x25519|secp|p256|p384|ecdh", a):
        return Q_HYBRID
    if re.search(r"sntrup761x25519", a):
        return Q_HYBRID
    if re.search(r"ml-kem|mlkem|ml-dsa|mldsa|slh-dsa|slhdsa|sphincs|falcon|fn-dsa", a):
        return Q_PQ
    if re.search(r"md5|(?<![a-z0-9])sha1(?![0-9])|-sha1\b|hmac-sha1|ssh-dss|\bdsa\b|3des|des-cbc|rc4|arcfour|group1-|group14-sha1|exchange-sha1|sslv[23]", a):
        return Q_WEAK
    if re.search(r"rsa", a) and bits and bits < 2048:
        return Q_WEAK
    if a in ("ec", "id-ecpublickey", "ecpublickey") or a.startswith("id-ec"):
        return Q_VULN  # OpenSSL's name for any EC public key (P-256, P-384, ...)
    if re.search(r"rsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|curve25519|diffie-hellman|nistp|secp|prime256|ecc|dh\b|elgamal|eddsa", a):
        return Q_VULN
    if re.search(r"aes(128|-128)|aes128", a):
        return Q_SYM_REDUCED
    if re.search(r"aes|chacha20|sha2|sha256|sha384|sha512|sha3|poly1305|umac|hmac", a):
        return Q_SYM
    return "unknown"


# role of a crypto use -> how much harvest-now-decrypt-later matters
ROLE_WEIGHT = {"key_exchange": 1.0, "encryption": 1.0, "signature": 0.6,
               "host_key": 0.6, "user_key": 0.6, "certificate": 0.6,
               "dkim": 0.4, "mac": 0.1, "cipher": 0.3, "library": 0.8}

# --------------------------------------------------------- collectors


def _run(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def _keygen_l(path_or_line):
    """Fingerprint a public key file -> (bits, type) without the comment."""
    rc, out, _ = _run(["ssh-keygen", "-lf", path_or_line])
    if rc != 0 or not out.strip():
        return None
    first = out.splitlines()[0].split()
    m = re.search(r"\(([A-Z0-9-]+)\)\s*$", out.splitlines()[0])
    return {"bits": int(first[0]) if first[0].isdigit() else None,
            "type": m.group(1) if m else "unknown", "fp": first[1][:23] + "..."}


SSH_KEYTYPE_ALG = {"RSA": "ssh-rsa", "DSA": "ssh-dss", "ECDSA": "ecdsa-sha2-nistp256",
                   "ED25519": "ssh-ed25519", "ECDSA-SK": "sk-ecdsa", "ED25519-SK": "sk-ed25519"}


def collect_ssh_client():
    items = []
    rc, _, err = _run(["ssh", "-V"])
    ver = (err or "").strip()
    items.append({"asset": "ssh client", "role": "software", "algorithm": ver, "version": ver})
    for q, role in (("kex", "key_exchange"), ("cipher", "cipher"), ("mac", "mac"), ("key", "host_key")):
        rc, out, _ = _run(["ssh", "-Q", q])
        for line in out.split():
            items.append({"asset": "ssh client supports", "role": role, "algorithm": line, "supported_only": True})
    return items, ver


def openssh_version_tuple(ver):
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", ver or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def collect_sshd(config_paths, hostkey_glob):
    items = []
    directives = {}
    for p in config_paths:
        for f in sorted(glob.glob(p)):
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        m = re.match(r"\s*(KexAlgorithms|HostKeyAlgorithms|Ciphers|MACs|PubkeyAcceptedAlgorithms|HostKey)\s+(\S+)", line, re.I)
                        if m:
                            directives.setdefault(m.group(1).lower(), []).append(m.group(2))
            except OSError:
                continue
    # HostKey values are file paths (the keys themselves are read below via
    # hostkey_glob), so they are recorded in `directives` but are not items.
    roles = {"kexalgorithms": "key_exchange", "ciphers": "cipher", "macs": "mac",
             "hostkeyalgorithms": "signature", "pubkeyacceptedalgorithms": "signature"}
    for k, vals in directives.items():
        if k not in roles:
            continue
        for v in vals:
            for alg in v.lstrip("+-^").split(","):
                if alg:
                    items.append({"asset": "sshd_config %s" % k, "role": roles[k],
                                  "algorithm": alg, "configured": True})
    for pub in sorted(glob.glob(hostkey_glob)):
        info = _keygen_l(pub)
        if info:
            items.append({"asset": "ssh host key " + os.path.basename(pub), "role": "host_key",
                          "algorithm": SSH_KEYTYPE_ALG.get(info["type"], info["type"].lower()),
                          "bits": info["bits"], "fp": info["fp"]})
    return items, directives


def collect_user_ssh(ssh_dir):
    items = []
    for pub in sorted(glob.glob(os.path.join(ssh_dir, "*.pub"))):
        info = _keygen_l(pub)
        if info:
            items.append({"asset": "user key " + os.path.basename(pub), "role": "user_key",
                          "algorithm": SSH_KEYTYPE_ALG.get(info["type"], info["type"].lower()),
                          "bits": info["bits"], "fp": info["fp"]})
    ak = os.path.join(ssh_dir, "authorized_keys")
    if os.path.exists(ak):
        with open(ak, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.search(r"(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-\S+@openssh.com)\s+([A-Za-z0-9+/=]+)", line)
                if not m:
                    continue
                bits = None
                if m.group(1) == "ssh-rsa":
                    bits = _rsa_bits_from_blob(m.group(2))
                items.append({"asset": "authorized_keys entry %d" % (i + 1), "role": "user_key",
                              "algorithm": m.group(1), "bits": bits,
                              "restricted": bool(re.match(r"(from=|command=|restrict|no-)", line))})
    kh = os.path.join(ssh_dir, "known_hosts")
    if os.path.exists(kh):
        counts = {}
        with open(kh, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 3 and not line.startswith("#"):
                    counts[parts[1]] = counts.get(parts[1], 0) + 1
        for alg, n in sorted(counts.items()):
            items.append({"asset": "known_hosts (%d entries)" % n, "role": "host_key", "algorithm": alg})
    return items


def _rsa_bits_from_blob(b64):
    import base64
    import struct
    try:
        raw = base64.b64decode(b64)
        pos, fields = 0, []
        for _ in range(3):
            (ln,) = struct.unpack(">I", raw[pos:pos + 4])
            fields.append(raw[pos + 4:pos + 4 + ln])
            pos += 4 + ln
        return int.from_bytes(fields[2], "big").bit_length()
    except Exception:
        return None


def tls_lib_pq_capable(version):
    """(pq_capable, note) from a TLS library version string such as
    "OpenSSL 3.5.1 1 Jul 2025" or "LibreSSL 3.3.6". OpenSSL 3.5 is the first
    release with ML-KEM/ML-DSA; versions are compared numerically, so 3.10
    and 4.x count as capable. LibreSSL and unknown libraries are reported as
    not capable, with a note saying why."""
    v = (version or "").strip()
    m = re.match(r"OpenSSL\s+(\d+)\.(\d+)", v)
    if m:
        ok = (int(m.group(1)), int(m.group(2))) >= (3, 5)
        return ok, ("OpenSSL >= 3.5: ML-KEM/ML-DSA available" if ok else "OpenSSL < 3.5: no ML-KEM/ML-DSA")
    if v.startswith("LibreSSL"):
        return False, "LibreSSL: not assessed as PQ-capable (ML-KEM support UNVERIFIED for this version)"
    if not v:
        return False, "missing"
    return False, "unrecognised TLS library version string; not assessed as PQ-capable"


def collect_tls_libs(probe_pq_tls=False, workdir=None):
    items = []
    rc, out, _ = _run(["/usr/bin/openssl", "version"])
    cap, note = tls_lib_pq_capable(out)
    items.append({"asset": "system openssl (/usr/bin/openssl)", "role": "library",
                  "algorithm": out.strip() or "missing", "pq_capable": cap, "note": note})
    import ssl
    cap, note = tls_lib_pq_capable(ssl.OPENSSL_VERSION)
    items.append({"asset": "python ssl module", "role": "library", "algorithm": ssl.OPENSSL_VERSION,
                  "pq_capable": cap, "note": note})
    node = shutil.which("node")
    if node:
        rc, out, _ = _run([node, "-p", "process.version+' '+process.versions.openssl"])
        ver = out.strip()
        osv = ver.split()[-1] if ver else ""
        m = re.match(r"(\d+)\.(\d+)", osv)
        cap = bool(m) and (int(m.group(1)), int(m.group(2))) >= (3, 5)
        item = {"asset": "node runtime", "role": "library", "algorithm": "node " + ver,
                "pq_capable": cap, "pq_tls_probe": "NOT_RUN"}
        if probe_pq_tls and cap and workdir:
            item["pq_tls_probe"] = probe_node_pq_tls(node, workdir)
        items.append(item)
    return items


PROBE_TIMEOUT = 20

_PROBE_JS = r"""
const tls=require("tls"),fs=require("fs");const sv=process.env.SV,cv=process.env.CV;
let s;try{s=tls.createServer({key:fs.readFileSync(process.env.K),cert:fs.readFileSync(process.env.C),ecdhCurve:sv,minVersion:"TLSv1.3"},x=>x.end("ok"));}catch(e){console.log("CONFIG_REJECTED");process.exit(0)}
s.on("tlsClientError",()=>{});
s.listen(0,"127.0.0.1",()=>{const cl=tls.connect({host:"127.0.0.1",port:s.address().port,rejectUnauthorized:false,ecdhCurve:cv},()=>{console.log("OK");cl.end();s.close()});
cl.on("error",e=>{console.log("FAILED");s.close()});});
"""


def probe_node_pq_tls(node, workdir):
    """Loopback-only: hybrid-only server must accept hybrid client and reject
    classical-only client. Returns VERIFIED / NOT_SUPPORTED / INCONCLUSIVE."""
    k, c = os.path.join(workdir, "probe.key"), os.path.join(workdir, "probe.crt")
    cnf = os.path.join(workdir, "probe.cnf")
    with open(cnf, "w") as fh:
        fh.write("[req]\ndistinguished_name=dn\n[dn]\n")
    rc, _, _ = _run(["/usr/bin/openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                     "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", k, "-out", c,
                     "-subj", "/CN=localhost", "-days", "1", "-config", cnf])
    if rc != 0:
        return "INCONCLUSIVE"

    def one(sv, cv):
        env = dict(os.environ, SV=sv, CV=cv, K=k, C=c)
        try:
            p = subprocess.run([node, "-e", _PROBE_JS], capture_output=True, text=True, env=env,
                               timeout=PROBE_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired):
            return "TIMEOUT"          # never VERIFIED, never a crash
        return p.stdout.strip()
    pos = one("X25519MLKEM768", "X25519MLKEM768")
    neg = one("X25519MLKEM768", "X25519")
    if pos == "OK" and neg == "FAILED":
        return "VERIFIED"
    if pos == "CONFIG_REJECTED":
        return "NOT_SUPPORTED"
    return "INCONCLUSIVE"


def collect_certs(paths, now=None):
    items = []
    for p in paths:
        for f in sorted(glob.glob(p)):
            try:
                with open(f, "rb") as fh:
                    data = fh.read(2 * 1024 * 1024)
            except OSError:
                continue
            for j, pem in enumerate(pkiutil.split_pem(data)):
                try:
                    info = pkiutil.inspect_cert(pem, now)
                except ValueError:
                    continue
                items.append({"asset": "certificate %s#%d" % (os.path.basename(f), j), "role": "certificate",
                              "algorithm": info["public_key_algorithm"], "family": info["family"],
                              "bits": info["key_bits"], "signature_algorithm": info["signature_algorithm"],
                              "not_after": info["not_after"].isoformat() if info["not_after"] else None,
                              "days_left": info["days_left"], "expired": info["expired"],
                              "is_ca": info["is_ca"],
                              "cert_findings": pkiutil.cert_findings(info)})
    return items


def collect_dkim(snapshot, domain, selectors):
    import base64
    from mail_guard_offline.crypto_prims import DERError, parse_rsa_public_key
    from mail_guard_offline.dkim import parse_tags
    items = []
    for s in selectors:
        name = "%s._domainkey.%s" % (s, domain)
        for rec in snapshot.get("txt", {}).get(name, []):
            rec = "".join(rec) if isinstance(rec, list) else rec
            try:
                t = parse_tags(rec)
            except ValueError:
                continue
            k = t.get("k", "rsa").lower()
            bits = None
            if k == "rsa" and t.get("p"):
                try:
                    bits = parse_rsa_public_key(base64.b64decode(t["p"] + "=" * (-len(t["p"]) % 4)))[0].bit_length()
                except (DERError, ValueError):
                    pass
            items.append({"asset": "DKIM key " + name, "role": "dkim",
                          "algorithm": "rsa" if k == "rsa" else k, "bits": bits})
    return items


def collect_wireguard():
    found = [p for p in (shutil.which("wg"), "/Applications/WireGuard.app") if p and os.path.exists(p)]
    return [{"asset": "wireguard", "role": "key_exchange",
             "algorithm": "Noise_IKpsk2 (Curve25519)" if found else "not installed",
             "installed": bool(found)}]


# --------------------------------------------------------- assessment

def assess(inventory):
    """Annotate items; return (items, findings, summary)."""
    findings = []
    items = []
    for it in inventory["items"]:
        it = dict(it)
        # certificates: the normalized key family is more reliable than
        # OpenSSL's raw name ("id-ecPublicKey" says nothing about the curve)
        alg = it.get("family") if it.get("role") == "certificate" and it.get("family") else it.get("algorithm")
        it["quantum_status"] = classify(alg, it.get("role"), it.get("bits"))
        if it.get("role") == "library" and "pq_capable" in it:
            it["quantum_status"] = "pq_capable" if it.get("pq_capable") else "not_pq_capable"
        elif it.get("role") == "software":
            it["quantum_status"] = "info"
        elif it.get("algorithm") == "not installed":
            it["quantum_status"] = "not_present"
        items.append(it)
        if it.get("supported_only"):
            continue  # capability list, not in use
        if it["quantum_status"] == Q_WEAK:
            findings.append({"id": "weak_algorithm", "severity": "high",
                             "asset": it["asset"], "algorithm": it.get("algorithm"), "bits": it.get("bits")})
        for cf in it.get("cert_findings", []):
            if cf["id"] != "cert_quantum_vulnerable":
                findings.append({"id": cf["id"], "severity": cf["severity"], "asset": it["asset"],
                                 "reason": cf["reason"]})
    # agility: SSH
    ssh_ver = openssh_version_tuple(inventory.get("ssh_version"))
    supported_kex = {i["algorithm"] for i in items if i.get("asset") == "ssh client supports" and i["role"] == "key_exchange"}
    agility = {}
    if ssh_ver:
        agility["ssh"] = {
            "version": "%d.%d" % ssh_ver,
            "hybrid_kex_available": sorted(a for a in supported_kex if classify(a) == Q_HYBRID),
            "mlkem_kex_available": any("mlkem" in a for a in supported_kex),
            "needs_upgrade_for_mlkem": ssh_ver < (9, 9),
        }
    libs = [i for i in items if i["role"] == "library" and "pq_capable" in i]
    agility["tls_libraries"] = {i["asset"]: i["quantum_status"] for i in libs}
    summary = score(items, agility)
    return items, findings, agility, summary


def score(items, agility):
    """Quantum Migration Risk Score 0-100 (higher = more risk).

    Per in-use item: weight(role) x status points
      weak_classical 100, quantum_vulnerable 70, symmetric_reduced 20,
      hybrid_pq 10, pq 0, symmetric_ok 0, not_pq_capable library 60.
    Score = weighted mean, +10 if SSH cannot do ML-KEM without an upgrade,
    capped at 100. Transparent on purpose: change the table, not the code.
    """
    pts = {Q_WEAK: 100, Q_VULN: 70, Q_SYM_REDUCED: 20, Q_HYBRID: 10, Q_PQ: 0, Q_SYM: 0,
           "not_pq_capable": 60, "pq_capable": 0}
    num = den = 0.0
    per_role = {}
    for it in items:
        if it.get("supported_only") or it["quantum_status"] not in pts:
            continue
        w = ROLE_WEIGHT.get(it.get("role"), 0.5)
        num += w * pts[it["quantum_status"]]
        den += w * 100
        r = per_role.setdefault(it.get("role"), {"n": 0, "vulnerable_or_weak": 0})
        r["n"] += 1
        if it["quantum_status"] in (Q_WEAK, Q_VULN, "not_pq_capable"):
            r["vulnerable_or_weak"] += 1
    base = 100.0 * num / den if den else 0.0
    if agility.get("ssh", {}).get("needs_upgrade_for_mlkem"):
        base += 10
    s = min(100, round(base))
    level = "CRITICAL" if s >= 80 else "HIGH" if s >= 60 else "MEDIUM" if s >= 35 else "LOW"
    return {"quantum_migration_risk_score": s, "level": level, "per_role": per_role}


def build_inventory(ssh_dir, sshd_paths, hostkey_glob, cert_paths=(), dns_snapshot=None,
                    dkim_domain=None, dkim_selectors=(), probe=False, workdir=None, now=None):
    items, ssh_ver = collect_ssh_client()
    sshd_items, _ = collect_sshd(sshd_paths, hostkey_glob)
    items += sshd_items
    items += collect_user_ssh(ssh_dir)
    items += collect_tls_libs(probe, workdir)
    items += collect_certs(cert_paths, now)
    items += collect_wireguard()
    if dns_snapshot and dkim_domain:
        items += collect_dkim(dns_snapshot, dkim_domain, dkim_selectors)
    return {"tool": "pqc_readiness", "version": VERSION, "mode": "READ_ONLY",
            "collected_at": datetime.now(timezone.utc).isoformat(), "host": os.uname().nodename,
            "ssh_version": ssh_ver, "items": items}


# --------------------------------------------------------- roadmap

def roadmap_md(items, findings, agility, summary):
    L = ["# Quantum Migration Roadmap (generated, proposals only)", "",
         "Nothing below has been applied. Every step that changes production SSH/TLS/DNS/mail",
         "configuration needs explicit operator approval.", "",
         "- Quantum Migration Risk Score: **%d / 100 (%s)**" % (summary["quantum_migration_risk_score"], summary["level"]),
         ""]
    weak = [f for f in findings if f["id"] == "weak_algorithm"]
    L += ["## Phase 0 - fix classically weak crypto first (now)", ""]
    L += ["- %s: `%s`%s" % (f["asset"], f["algorithm"], " (%s bits)" % f["bits"] if f.get("bits") else "") for f in weak] or ["- none found"]
    certs = [f for f in findings if f["id"].startswith("cert_")]
    L += ["", "## Phase 0b - certificates", ""]
    L += ["- %s: %s" % (f["asset"], f["reason"]) for f in certs] or ["- none flagged"]
    ssh = agility.get("ssh", {})
    L += ["", "## Phase 1 - key exchange (harvest-now-decrypt-later exposure)", ""]
    if ssh:
        L.append("- OpenSSH %s: hybrid KEX available: %s" % (ssh["version"], ", ".join(ssh["hybrid_kex_available"]) or "none"))
        if ssh["needs_upgrade_for_mlkem"]:
            L.append("- ML-KEM hybrid (`mlkem768x25519-sha256`) needs OpenSSH >= 9.9 -> plan an OS/OpenSSH upgrade")
    for asset, st in agility.get("tls_libraries", {}).items():
        L.append("- %s: %s" % (asset, st))
    L += ["- TLS: prefer `X25519MLKEM768` where the stack supports it (OpenSSL >= 3.5)", "",
          "## Phase 2 - signatures and PKI", "",
          "- Inventory every RSA/ECDSA/Ed25519 key above; track IETF LAMPS ML-DSA certificate profiles",
          "- No ML-DSA/SLH-DSA in public WebPKI or DKIM today: keep classical keys >= RSA-2048 / Ed25519 and stay agile",
          "", "## Phase 3 - continuous monitoring", "",
          "- Re-run `pqc.py inventory` + `assess` monthly; alert on new weak items and certs < 30 days", ""]
    return "\n".join(L)
