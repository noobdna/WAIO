"""S/MIME, OpenPGP and signature-forgery checks.

S/MIME: signed messages are verified with the local `openssl smime
-verify`. Trust in the chain needs an operator-supplied CA file
(`smime_ca_file`). Without one, the signature math is checked but the
signer identity stays NOT_VERIFIED.
OpenPGP: structural parsing only (signature packet: algorithms, issuer,
signer UID). Cryptographic verification is NOT_SUPPORTED (no gpg here).

A valid signature only proves the holder of that certificate or key
signed the message. It is never treated as proof of safety.
"""

import base64
import os
import re
import subprocess
import tempfile

from .pkiutil import OPENSSL, inspect_cert, split_pem

FAKE_SIGNATURE_CLAIMS = [
    "digitally signed", "this message is signed", "verified sender",
    "signature verified", "secured by s/mime", "電子署名済み", "電子署名付き",
    "このメールは電子署名", "署名済みメール", "認証済み送信者", "なりすましではありません",
]


def detect(msg):
    """Structure scan. Returns dict of what signature material exists."""
    out = {"smime_signed": False, "smime_enveloped": False, "pgp_signed": False,
           "pgp_encrypted": False, "p7s_attachments": [], "pgp_sig_blobs": []}
    for part in msg.walk():
        ct = part.get_content_type()
        params = {k.lower(): (v or "").lower() for k, v in (part.get_params() or [])}
        proto = params.get("protocol", "")
        if ct == "multipart/signed" and "pkcs7-signature" in proto:
            out["smime_signed"] = True
        if ct == "multipart/signed" and "pgp-signature" in proto:
            out["pgp_signed"] = True
        if ct in ("application/pkcs7-mime", "application/x-pkcs7-mime"):
            st = params.get("smime-type", "")
            if st == "signed-data":
                out["smime_signed"] = True
            else:
                out["smime_enveloped"] = True
        if ct == "multipart/encrypted" and "pgp-encrypted" in proto:
            out["pgp_encrypted"] = True
        fn = (part.get_filename() or "").lower()
        if fn.endswith(".p7s") or ct in ("application/pkcs7-signature", "application/x-pkcs7-signature"):
            out["p7s_attachments"].append(fn or ct)
        if ct == "application/pgp-signature":
            payload = part.get_payload(decode=True) or b""
            out["pgp_sig_blobs"].append(payload)
        if ct == "text/plain" and not part.is_multipart():
            body = part.get_payload(decode=True) or b""
            if b"-----BEGIN PGP SIGNED MESSAGE-----" in body:
                out["pgp_signed"] = True
                m = re.search(rb"-----BEGIN PGP SIGNATURE-----.*?-----END PGP SIGNATURE-----", body, re.S)
                if m:
                    out["pgp_sig_blobs"].append(m.group(0))
    return out


def smime_verify(raw, ca_file=None):
    """-> {"signature": pass|fail|error, "chain": VERIFIED|UNTRUSTED|NOT_VERIFIED,
           "signers": [cert info...]}"""
    res = {"signature": "error", "chain": "NOT_VERIFIED", "signers": [], "detail": ""}
    rc, out, err = _openssl(["smime", "-pk7out"], raw)
    certs = []
    if rc == 0 and out:
        rc2, pem, _ = _openssl(["pkcs7", "-print_certs"], out)
        if rc2 == 0:
            for c in split_pem(pem):
                try:
                    certs.append(inspect_cert(c))
                except ValueError:
                    pass
    res["signers"] = certs
    res["actual_signers"] = []
    with tempfile.TemporaryDirectory(prefix="mgm-smime-") as td:
        signer_pem = os.path.join(td, "signer.pem")
        rc, _, err = _openssl(["smime", "-verify", "-noverify", "-signer", signer_pem,
                               "-out", "/dev/null"], raw)
        res["signature"] = "pass" if rc == 0 else "fail"
        if rc != 0:
            res["detail"] = err.decode("utf-8", "replace").splitlines()[0:1]
            return res
        # -signer writes only the certificate(s) that produced a verified
        # SignerInfo, not the whole certificate bag in the PKCS#7.
        try:
            with open(signer_pem, "rb") as fh:
                spem = fh.read()
        except OSError:
            spem = b""
        for c in split_pem(spem):
            try:
                res["actual_signers"].append(inspect_cert(c))
            except ValueError:
                pass
    if ca_file:
        rc, _, err = _openssl(["smime", "-verify", "-CAfile", ca_file, "-purpose", "smimesign",
                               "-out", "/dev/null"], raw)
        res["chain"] = "VERIFIED" if rc == 0 else "UNTRUSTED"
        if rc != 0:
            res["detail"] = [l for l in err.decode("utf-8", "replace").splitlines() if "error" in l.lower()][:2]
    return res


def _openssl(args, data):
    try:
        p = subprocess.run([OPENSSL] + args, input=data, capture_output=True, timeout=20)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, b"", str(e).encode()


# ---------------------------------------------------------- OpenPGP parse

PGP_PK_ALGS = {1: "RSA", 2: "RSA-E", 3: "RSA-S", 16: "Elgamal", 17: "DSA", 18: "ECDH",
               19: "ECDSA", 22: "EdDSA-legacy", 25: "X25519", 26: "X448", 27: "Ed25519",
               28: "Ed448"}
PGP_HASH = {1: "MD5", 2: "SHA1", 3: "RIPEMD160", 8: "SHA256", 9: "SHA384", 10: "SHA512",
            11: "SHA224", 12: "SHA3-256", 14: "SHA3-512"}


def _dearmor(blob):
    m = re.search(rb"-----BEGIN PGP SIGNATURE-----\r?\n(.*?)-----END PGP SIGNATURE-----", blob, re.S)
    if not m:
        return blob  # assume binary
    body = m.group(1)
    lines = [l for l in body.split(b"\n")]
    # skip armor headers (until empty line)
    if b"" in [l.strip() for l in lines]:
        idx = [l.strip() for l in lines].index(b"")
        if any(b":" in l for l in lines[:idx]):
            lines = lines[idx + 1:]
    data = b"".join(l.strip() for l in lines if not l.startswith(b"="))
    return base64.b64decode(data + b"=" * (-len(data) % 4))


def parse_pgp_signature(blob):
    """Parse the first signature packet (v4/v6). Structural only.

    Never raises: the blob is attacker-controlled, and an exception here would
    replace the whole message report with `analyzer_error`.
    """
    try:
        d = _dearmor(blob)
    except (ValueError, base64.binascii.Error):
        return {"error": "armor"}
    try:
        return _parse_pgp_packet(d)
    except (IndexError, ValueError, OverflowError):
        return {"error": "truncated or malformed packet"}


def _parse_pgp_packet(d):
    if not d or not d[0] & 0x80:
        return {"error": "not a packet"}
    tag_byte = d[0]
    pos = 1
    if tag_byte & 0x40:  # new format
        tag = tag_byte & 0x3F
        l0 = d[pos]
        if l0 < 192:
            ln, pos = l0, pos + 1
        elif l0 < 224:
            ln, pos = ((l0 - 192) << 8) + d[pos + 1] + 192, pos + 2
        elif l0 == 255:
            ln, pos = int.from_bytes(d[pos + 1:pos + 5], "big"), pos + 5
        else:
            return {"error": "partial length"}
    else:
        tag = (tag_byte >> 2) & 0x0F
        lt = tag_byte & 3
        n = {0: 1, 1: 2, 2: 4}.get(lt)
        if n is None:
            return {"error": "indeterminate length"}
        ln, pos = int.from_bytes(d[pos:pos + n], "big"), pos + n
    if tag != 2:
        return {"error": "first packet is not a signature (tag %d)" % tag}
    p = d[pos:pos + ln]
    if len(p) < 6:
        return {"error": "short packet"}
    ver = p[0]
    res = {"version": ver, "issuer_key_id": None, "issuer_fpr": None, "signer_uid": None,
           "created": None}
    if ver not in (4, 6):
        res["error"] = "unsupported signature version %d" % ver
        return res
    res["sig_type"], pk, h = p[1], p[2], p[3]
    res["pubkey_alg"] = PGP_PK_ALGS.get(pk, "alg%d" % pk)
    res["hash_alg"] = PGP_HASH.get(h, "hash%d" % h)
    i = 4
    for area in ("hashed", "unhashed"):
        if ver == 4:
            n = int.from_bytes(p[i:i + 2], "big")
            i += 2
        else:
            n = int.from_bytes(p[i:i + 4], "big")
            i += 4
        sub = p[i:i + n]
        i += n
        j = 0
        while j < len(sub):
            l0 = sub[j]
            if l0 < 192:
                sl, j = l0, j + 1
            elif l0 < 255:
                sl, j = ((l0 - 192) << 8) + sub[j + 1] + 192, j + 2
            else:
                sl, j = int.from_bytes(sub[j + 1:j + 5], "big"), j + 5
            st = sub[j] & 0x7F
            sv = sub[j + 1:j + sl]
            j += sl
            if st == 2 and len(sv) == 4:
                res["created"] = int.from_bytes(sv, "big")
            elif st == 16:
                res["issuer_key_id"] = sv.hex()
            elif st == 33 and sv:
                res["issuer_fpr"] = sv[1:].hex()
            elif st == 28:
                res["signer_uid"] = sv.decode("utf-8", "replace")
            if area == "unhashed" and st == 28:
                res["signer_uid_unhashed"] = True
    return res


def findings(msg, raw, from_addr, body_text, cfg):
    """Return (list of (id, severity, reason, evidence), summary dict)."""
    f = []
    det = detect(msg)
    summary = {"structure": {k: v for k, v in det.items() if k != "pgp_sig_blobs"},
               "smime": None, "pgp": []}
    has_sig = det["smime_signed"] or det["pgp_signed"]
    low = body_text.lower()
    claims = [c for c in FAKE_SIGNATURE_CLAIMS if c in low or c in body_text]
    if claims and not has_sig:
        f.append(("signature_claim_without_signature", "medium",
                  "body claims the mail is signed/verified but it carries no signature",
                  {"claims": claims[:3]}))
    if det["p7s_attachments"] and not det["smime_signed"]:
        f.append(("smime_signature_misplaced", "medium",
                  "a .p7s signature is attached but does not wrap the content "
                  "(it signs nothing the reader sees)", {"files": det["p7s_attachments"][:3]}))
    fa = (from_addr or "").lower()
    if det["smime_signed"]:
        v = smime_verify(raw, cfg.get("smime_ca_file"))
        summary["smime"] = {"signature": v["signature"], "chain": v["chain"],
                            "signers": [{"emails": s["emails"], "subject": s["subject"],
                                         "family": s["family"], "key_bits": s["key_bits"],
                                         "expired": s["expired"], "self_signed": s["self_signed"],
                                         "signature_algorithm": s["signature_algorithm"]}
                                        for s in v.get("actual_signers") or []],
                            "bag_certificates": len(v["signers"])}
        if v["signature"] != "pass":
            f.append(("smime_signature_invalid", "high",
                      "S/MIME signature does not verify (content altered or forged)",
                      {"detail": v["detail"]}))
        else:
            # Identity comes from the certificate that actually signed, never
            # from other certificates an attacker can add to the bag.
            leaf = v.get("actual_signers") or []
            emails = sorted({e for s in leaf for e in s["emails"]})
            if not leaf:
                f.append(("smime_signer_unidentified", "medium",
                          "signature verifies but the signing certificate could not be "
                          "identified; signer identity unknown", {}))
            elif fa and fa not in emails:
                f.append(("smime_signer_from_mismatch", "high",
                          "valid S/MIME signature by a certificate whose address is "
                          "not the From address", {"cert_emails": emails[:5]}))
            if v["chain"] == "UNTRUSTED":
                f.append(("smime_untrusted_chain", "medium",
                          "S/MIME signer certificate does not chain to a trusted CA",
                          {"detail": v["detail"]}))
            elif v["chain"] == "NOT_VERIFIED":
                f.append(("smime_chain_not_checked", "info",
                          "no CA file configured; signer identity not verified", {}))
            for s in leaf:
                if s["expired"]:
                    f.append(("smime_cert_expired", "medium", "signer certificate expired", {}))
                if s["self_signed"]:
                    f.append(("smime_self_signed", "medium", "signer certificate is self-signed", {}))
    for blob in det["pgp_sig_blobs"]:
        info = parse_pgp_signature(blob)
        summary["pgp"].append(info)
        uid = (info.get("signer_uid") or "").lower()
        if uid and fa and fa not in uid:
            f.append(("pgp_signer_uid_mismatch", "medium",
                      "PGP signer user ID does not contain the From address "
                      "(signature not cryptographically verified here)", {"signer_uid": uid[:100]}))
        if info.get("hash_alg") in ("MD5", "SHA1", "RIPEMD160"):
            f.append(("pgp_weak_hash", "medium", "PGP signature uses " + info["hash_alg"], {}))
    if det["pgp_signed"]:
        f.append(("pgp_not_verified", "info",
                  "OpenPGP signature present; cryptographic verification NOT_SUPPORTED on this host", {}))
    return f, summary
