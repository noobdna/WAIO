"""X.509 inspection via the local `openssl` binary (LibreSSL or OpenSSL).

Read-only: certificates are passed on stdin; nothing is written to disk and
no network is used. Shared by S/MIME checks and the PQC readiness monitor.
"""

import re
import shutil
import subprocess
from datetime import datetime, timezone

OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"

QUANTUM_VULNERABLE = ("rsa", "ec", "ed25519", "ed448", "dsa", "dh", "x25519", "x448")


def _run(args, data, timeout=15):
    p = subprocess.run([OPENSSL] + args, input=data, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def split_pem(data):
    return re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\s*", data, re.S)


def _date(s):
    s = " ".join(s.split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def inspect_cert(pem, now=None):
    """-> dict describing one PEM certificate (raises ValueError if unparsable)."""
    now = now or datetime.now(timezone.utc)
    rc, out, err = _run(["x509", "-noout", "-text", "-subject", "-issuer",
                         "-startdate", "-enddate", "-fingerprint", "-sha256", "-email"], pem)
    if rc != 0:
        raise ValueError("openssl could not parse certificate")
    t = out.decode("utf-8", "replace")
    info = {"subject": None, "issuer": None, "not_before": None, "not_after": None,
            "sha256": None, "signature_algorithm": None, "public_key_algorithm": None,
            "key_bits": None, "curve": None, "is_ca": False, "self_signed": False,
            "emails": [], "days_left": None, "expired": False}
    m = re.search(r"^subject=\s*(.*)$", t, re.M)
    info["subject"] = m.group(1).strip() if m else None
    m = re.search(r"^issuer=\s*(.*)$", t, re.M)
    info["issuer"] = m.group(1).strip() if m else None
    m = re.search(r"^notBefore=(.*)$", t, re.M)
    info["not_before"] = _date(m.group(1)) if m else None
    m = re.search(r"^notAfter=(.*)$", t, re.M)
    info["not_after"] = _date(m.group(1)) if m else None
    m = re.search(r"(?i)^sha256 Fingerprint=(.*)$", t, re.M)
    info["sha256"] = m.group(1).strip().replace(":", "").lower() if m else None
    m = re.search(r"Signature Algorithm:\s*(\S+)", t)
    info["signature_algorithm"] = m.group(1) if m else None
    m = re.search(r"Public Key Algorithm:\s*(\S+)", t)
    pka = m.group(1) if m else ""
    info["public_key_algorithm"] = pka
    m = re.search(r"Public-Key:\s*\((\d+) bit\)", t)
    info["key_bits"] = int(m.group(1)) if m else None
    m = re.search(r"(?:ASN1 OID|NIST CURVE):\s*(\S+)", t)
    info["curve"] = m.group(1) if m else None
    info["is_ca"] = bool(re.search(r"CA:TRUE", t))
    info["self_signed"] = info["subject"] == info["issuer"]
    emails = set(re.findall(r"email:([^\s,]+)", t))
    emails |= set(re.findall(r"emailAddress\s*=\s*([^,/\s]+)", info["subject"] or ""))
    for line in t.splitlines():
        # a bare address on its own line (no "email:" / "DirName:" prefix)
        if "@" in line and re.fullmatch(r"\s*[^\s@:]+@[^\s@:]+\s*", line):
            emails.add(line.strip())
    info["emails"] = sorted(e.lower() for e in emails)
    if info["not_after"]:
        delta = info["not_after"] - now
        info["days_left"] = int(delta.total_seconds() // 86400)
        info["expired"] = delta.total_seconds() < 0
    info["family"] = key_family(pka)
    return info


def key_family(pka):
    p = (pka or "").lower()
    if "rsa" in p:
        return "rsa"
    if "ed25519" in p:
        return "ed25519"
    if "ed448" in p:
        return "ed448"
    if "id-ecpublickey" in p or p.startswith("ec"):
        return "ec"
    # PQ names contain "dsa": test them before classical DSA.
    if "ml-dsa" in p or "mldsa" in p:
        return "ml-dsa"
    if "slh-dsa" in p or "slhdsa" in p:
        return "slh-dsa"
    if "dsa" in p:
        return "dsa"
    return p or "unknown"


def cert_findings(info, warn_days=30):
    f = []
    sig = (info.get("signature_algorithm") or "").lower()
    if info["expired"]:
        f.append(("cert_expired", "high", "certificate expired"))
    elif info["days_left"] is not None and info["days_left"] <= warn_days:
        f.append(("cert_expiring", "medium", "certificate expires in %d days" % info["days_left"]))
    if "md5" in sig or "sha1" in sig:
        f.append(("cert_weak_signature_hash", "high", "signature uses " + sig))
    if info["family"] == "rsa" and info["key_bits"] and info["key_bits"] < 2048:
        f.append(("cert_rsa_lt_2048", "high", "RSA %d bits" % info["key_bits"]))
    if info["family"] == "dsa":
        f.append(("cert_dsa", "high", "DSA key"))
    if info["family"] in QUANTUM_VULNERABLE:
        f.append(("cert_quantum_vulnerable", "info",
                  "%s key is breakable by a cryptographically relevant quantum computer" % info["family"]))
    return [{"id": i, "severity": s, "reason": r} for i, s, r in f]
