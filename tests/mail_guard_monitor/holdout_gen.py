#!/usr/bin/env python3
"""Held-out evaluation set, written AFTER the detector code was frozen.

These cases were not used to tune any rule. Expected-miss cases are kept on
purpose (honest FN measurement). Same conventions as gen_fixtures.py.
"""

import base64
import io
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_fixtures import (ar, dkimsig, mixed, msg, rcv_ext, rcv_mx, std,  # noqa: E402
                          TXT, HTMLH)

CASES, EXPECT = {}, {}


def case(name, label, data, note=""):
    CASES[name] = data
    EXPECT[name] = {"label": label, "note": note}


EV = rcv_mx("mx.evil.test", "198.51.100.5")
OK = [ar(), rcv_mx("mail.example.com", "192.0.2.10"), dkimsig("example.com")]
NOAUTH = ar(dmarc="none", spf="pass", dkim="none", mf="evil.test", hf="evil.test", hd="")

# ---- attacks
case("H01_upper_scheme_anchor.eml", "phish", msg([NOAUTH, EV] + std("Info <i@evil.test>", rp="i@evil.test"),
     HTMLH, '<a href="HTTPS://Login.Evil.Test/x">www.example.com/login</a>\r\n'))
_idn = "exаmple.com".encode("idna").decode()
case("H02_idn_from_full_auth.eml", "phish", msg(
    [ar(mf=_idn, hd=_idn, hf=_idn), rcv_mx("mx." + _idn, "198.51.100.70"), dkimsig(_idn)] +
    std("Example <support@%s>" % _idn, rp="b@" + _idn),
    TXT, "Your invoice is ready: https://%s/inv\r\n" % _idn))
case("H03_open_redirect.eml", "phish", msg([NOAUTH, EV] + std("Info <i@evil.test>", rp="i@evil.test"),
     TXT, "Verify your account: https://www.google.com/url?q=https://evil.test/x\r\n"),
     note="expected miss: open redirect on a reputable domain")
case("H04_qr_only.eml", "phish", msg([NOAUTH, EV] + std("IT <it@evil.test>", "MFA re-enrol", rp="it@evil.test"),
     HTMLH, '<p>Scan the QR code to keep your mailbox.</p><img src="cid:qr1">\r\n'),
     note="expected miss: QR image, no URL text")
_z = io.BytesIO()
with zipfile.ZipFile(_z, "w") as zf:
    zf.writestr("invoice.html", "<form action='https://evil.test/p'></form>")
_h, _b = mixed("Invoice.", [("invoice.zip", "application/zip", _z.getvalue())])
case("H05_html_in_zip.eml", "phish", msg([NOAUTH, EV] + std("Billing <b@evil.test>", rp="b@evil.test"), _h, _b),
     note="expected miss: archive contents not inspected")
case("H06_freemail_lure.eml", "phish", msg(
    [ar(mf="freemail.test", hd="freemail.test", hf="freemail.test"), rcv_mx("smtp.freemail.test", "198.51.100.80"),
     dkimsig("freemail.test")] + std("Example Support Team <example.support.team@freemail.test>",
                                     rp="example.support.team@freemail.test"),
     TXT, "アカウントが停止されます。本人確認: https://example-support.freemail.test/check\r\n"))
case("H07_pages_dev.eml", "phish", msg([NOAUTH, EV] + std("Info <i@evil.test>", rp="i@evil.test"),
     TXT, "Sign in: https://example-login.pages.dev/\r\n"))
case("H08_encoded_display_spoof.eml", "phish", msg([NOAUTH, EV] + std(
    "=?UTF-8?B?%s?= <x@evil.test>" % base64.b64encode("サポート support@example.com".encode()).decode(),
    rp="x@evil.test"), TXT, "hello\r\n"))
case("H09_form_post.eml", "phish", msg([NOAUTH, EV] + std("Info <i@evil.test>", rp="i@evil.test"),
     HTMLH, '<form action="https://collect.evil.test/p"><input type=password name=pw></form>\r\n'),
     note="form in body; no specific rule for forms")
case("H10_no_return_path_dmarc_fail.eml", "spoof", msg(
    [ar(dmarc="fail", spf="none", dkim="none", mf="evil.test", hf="example.com", hd=""), EV,
     "From: Example <ceo@example.com>", "To: user@example.org", "Subject: hi",
     "Date: Thu, 03 Dec 2026 10:00:00 +0900", "Message-ID: <h10@evil.test>"], TXT, "call me\r\n"))
case("H11_uppercase_ar.eml", "spoof", msg(
    ["Authentication-Results: MX.CLOUDFLARE.NET; SPF=FAIL smtp.mailfrom=evil.test; DMARC=FAIL header.from=example.com",
     EV] + std("Example <a@example.com>", rp="a@evil.test"), TXT, "hi\r\n"))
case("H12_comment_pass_trick.eml", "spoof", msg(
    ["Authentication-Results: mx.cloudflare.net; spf=fail (dmarc=pass) smtp.mailfrom=evil.test; dmarc=fail (p=reject) header.from=example.com",
     EV] + std("Example <a@example.com>", rp="a@evil.test"), TXT, "hi\r\n"))
case("H13_legit_share_lure.eml", "phish", msg(
    [ar(mf="share.example.net", hd="share.example.net", hf="share.example.net"),
     rcv_mx("o.share.example.net", "192.0.2.90"), dkimsig("share.example.net")] +
    std("Share Service <noreply@share.example.net>", rp="b@share.example.net"),
    TXT, "A document was shared with you. Verify your account to view: https://share.example.net/d/abc\r\n"),
    note="expected miss: abuse of a legitimate sharing service")

# ---- legitimate
case("H14_bank_furikomi_legit.eml", "legit", msg(OK + std("Example Bank <info@example.com>", "振込完了のお知らせ"),
     TXT, "お振込が完了しました。詳細: https://www.example.com/account\r\n"))
case("H15_helpdesk_reply_to.eml", "legit", msg(OK + std("Example <support@example.com>",
     extra=["Reply-To: support@helpdesk.example.net"]), TXT, "Ticket #123 updated.\r\n"))
case("H16_marketing_shortener.eml", "legit", msg(OK + std("Example <news@example.com>"),
     TXT, "Sale today: https://bit.ly/3xyz\r\n"))
case("H17_apple_receipt.eml", "legit", msg(
    [ar(mf="apple.com", hd="apple.com", hf="apple.com"), rcv_mx("mail-out.apple.com", "192.0.2.17"),
     dkimsig("apple.com")] + std("Apple <no_reply@email.apple.com>", "Your receipt", rp="b@email.apple.com"),
    HTMLH, '<a href="https://www.apple.com/receipt">apple.com</a>\r\n'))
case("H18_long_internal_chain.eml", "legit", msg(
    [ar(), rcv_mx("edge.example.com", "192.0.2.10")] +
    [rcv_ext("h%d.int.example.com" % i, "10.0.0.%d" % i, "h%d.int.example.com" % (i + 1)) for i in range(8)] +
    [dkimsig("example.com")] + std("Example <ops@example.com>"), TXT, "report\r\n"))
case("H19_user_forward.eml", "legit", msg(
    [ar(mf="freemail.test", hd="freemail.test", hf="freemail.test"), rcv_mx("smtp.freemail.test", "192.0.2.80"),
     dkimsig("freemail.test")] + std("Friend <friend@freemail.test>", "Fwd: receipt", rp="friend@freemail.test"),
    TXT, "FYI\r\n---- Forwarded ----\r\nReceipt: https://www.paypal.com/activity\r\n"))
case("H20_esp_dmarc_pass.eml", "legit", msg(
    [ar(mf="esp.example.net", hd="example.com", hf="example.com"), rcv_mx("o.esp.example.net", "192.0.2.21"),
     dkimsig("example.com")] + std("Example <news@example.com>", rp="b@esp.example.net"),
    HTMLH, '<a href="https://click.esp.example.net/t/1">Read more</a>\r\n'))
case("H21_legit_2fa_ja.eml", "legit", msg(OK + std("Example <security@example.com>", "ログイン通知"),
     TXT, "異常なログインを検知しました。心当たりがない場合: https://example.com/security\r\n"))
case("H22_legit_calendar.eml", "legit", msg(OK + std("Example <cal@example.com>", "Meeting"),
     ['Content-Type: text/calendar; method=REQUEST; charset=utf-8'],
     "BEGIN:VCALENDAR\r\nURL:https://meet.example.com/abc\r\nEND:VCALENDAR\r\n"))


def main(out):
    os.makedirs(out, exist_ok=True)
    for n, d in CASES.items():
        with open(os.path.join(out, n), "wb") as fh:
            fh.write(d)
    with open(os.path.join(out, "expected.json"), "w", encoding="utf-8") as fh:
        json.dump(EXPECT, fh, ensure_ascii=False, indent=1, sort_keys=True)


if __name__ == "__main__":
    main(sys.argv[1])
