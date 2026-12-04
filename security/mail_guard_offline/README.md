# MAIL GUARD offline analyzer (WAIO-MG-001)

Offline, **monitor-only** analyzer for `.eml` and Apple Mail `.emlx` files.
Python 3.9+, standard library only. Formerly `security/mail_guard_monitor`
(v0.1); renamed so it is not confused with `security/mail_guard` (the
Cloudflare Worker event pipeline, PR #242). It is a regular package: import
it as `mail_guard_offline.<module>` with `security/` appended to `sys.path`.

It never deletes, moves, quarantines, forwards or sends mail. It makes no
network access (no DNS lookups, no URL fetches) and never writes into the
input directory: the CLI refuses an audit-log path inside the input
directory (exit 3).

```
mgo.py scan   <file.eml|file.emlx|dir> --audit-log LOG [--config CFG] [--no-redact] [--quiet]
mgo.py list   --audit-log LOG [--legacy]
mgo.py report --audit-log LOG [--out report.md] [--legacy]
mgo.py verify --audit-log LOG [--legacy]   # exit 2 if the chain is broken
```

## What it checks

| # | Area | Findings (ids) |
|---|------|----------------|
| 1 | `.eml` ingest | size cap 25 MiB, empty / non-mail input -> `not_assessed` |
| 2 | MIME / headers | `mime_defects`, `from_header_count`, `message_id_*`, `date_*`, charset fallback (ISO-2022-JP, Shift_JIS/cp932, UTF-8) |
| 3 | SPF/DKIM/DMARC results | read from **trusted** `Authentication-Results` only; worst result wins: `dmarc_fail`, `spf_fail`, `spf_softfail`, `dkim_fail`, `dmarc_not_pass` |
| 4 | Trusted receiver | `trusted_authserv_ids` + `trusted_receiver_suffixes`: a trusted A-R must sit above our boundary `Received`; otherwise `forged_auth_results` (critical). Foreign authserv-ids give `untrusted_auth_results_ignored` |
| 5 | Alignment | From vs Return-Path vs DKIM `d=` (relaxed, org-domain): `return_path_misaligned`, `dkim_d_misaligned`, `dmarc_header_from_mismatch`, `dmarc_pass_without_alignment`, `display_name_spoof`, `reply_to_divergent`, `lookalike_domain` |
| 6 | Path / IP | `boundary_ip_not_public`, `received_time_reversal`, `too_many_hops`, `helo_is_ip_literal`, `no_received` |
| 7 | URLs | `url_userinfo`, `url_ip_literal` (incl. integer IPs), `url_obfuscated_slashes`, `url_punycode`, `url_shortener`, `url_brand_impersonation`, `url_anchor_mismatch`, `url_script_scheme` |
| 7b | Content | `attachment_dangerous`, `attachment_double_extension`, `attachment_rtlo`, `credential_lure_with_risk`, `bec_payment_request` |
| 8 | Audit log | BOZE hash chain + reports sidecar (see below), mode 0600, secret scrubbing; by default every mailbox local part in any field, URL paths/queries, subject, Message-ID and X-Originating-IP are hashed, URL userinfo and sender-written free text (display names, raw From, anchor text) are dropped (`--no-redact` is for synthetic data only) |
| 9 | Reporting | `list` (table), `report` (Markdown) |

Verdicts: `likely_malicious` / `suspicious` / `review` / `no_issue_detected` /
`not_assessed`. Every record carries `mode: MONITOR_ONLY`,
`action_taken: none`, `crypto_verified: false`.

## Audit log (integration decision D-3)

`--audit-log LOG` is written through `auditstore.py`, which chains every
report through the BOZE audit log (`boze/audit/auditlog.py`): one writer at
a time (flock), a checkpoint that catches a cut-off tail, constant-cost
appends, and appends refused once the files no longer match. The full
redacted report goes to `LOG.reports.jsonl`; the chain record carries its
SHA-256. Files: `LOG`, `LOG.checkpoint`, `LOG.lock`, `LOG.reports.jsonl`,
`LOG.reports.checkpoint`, `LOG.store.lock`, all next to `LOG` (which must be
outside the input directory).

v0.1 logs (`mail_guard_monitor`, own JSONL chain, no lock) are read-only:
`verify|list|report --legacy`. Nothing writes that format any more.
`samples/legacy-v01-audit-sample.jsonl` is one.

## Forwarded mail (ported from PR #176)

`details.forwarding` records Cloudflare Email Routing evidence: whether the
path went through Cloudflare, whether the Return-Path is an SRS rewrite, and
which alias received the message (`X-Forwarded-For` / `X-Forwarded-To`;
addresses are redacted like everywhere else).

`cloudflare_email_routing` counts only **trusted** evidence: a Cloudflare
`by` host on one of our own top hops (the contiguous run of Received headers
whose `by` matches `trusted_receiver_suffixes`) or a Cloudflare authserv-id on
a trusted Authentication-Results. A Cloudflare name that appears only below
that boundary could have been written by the sender; it is reported as
`cloudflare_routing_claimed_untrusted` and changes nothing. An SRS
Return-Path becomes `return_path_srs_forwarded` (info) instead of
`return_path_misaligned` only with trusted Cloudflare evidence. A forwarding
chain whose top hop is a receiver not in the trust config gets no exemption.

`.emlx` unwrapping (`read_message`) applies to `.emlx` files only;
`analyze_bytes` analyzes bytes exactly as given.

## Two layers of authentication evidence

1. **Header layer (`mgm_lib`)**: SPF/DKIM/DMARC values are *copied* from a trusted receiver's
   `Authentication-Results`. `crypto_verified: false`.
2. **Local layer (`intel`, `scan --dns-snapshot`)**: SPF (RFC 7208), DKIM (rsa-sha256 and ed25519-sha256,
   real signature verification, checked against RFC 8463 Appendix A) and DMARC (RFC 7489) are computed here
   from the message bytes and a **DNS snapshot**. Results are only as current and authentic as that
   snapshot (`details.local_auth.dns_source`). Disagreement with the receiver is a finding.

Also in `intel`: TLS evidence from Received headers (header-reported), S/MIME verification via the
local `openssl` (chain trust only with `smime_ca_file`), OpenPGP structure (no crypto: gpg is absent),
fake "this message is signed" claims, MTA-STS/TLS-RPT and DNS posture/diff (`dns-check`, `dns-diff`).

A pass never lowers the score. `authenticated_but_risky` marks authenticated mail that is still flagged.

## Config (JSON, unknown keys rejected)

See `DEFAULT_CONFIG` in `mgm_lib.py`. The keys to set for real use are:

- `trusted_authserv_ids`: the authserv-id(s) your own receiving MX writes.
- `trusted_receiver_suffixes`: the `by` host suffixes of your own MX hops.
- `protected_domains`: your own and partner domains, so lookalikes of them get flagged.

The defaults trust `mx.cloudflare.net` (Email Routing). Mail exported from
another mailbox provider needs that provider's values. The values for any
real provider are UNVERIFIED until they are checked against real headers.

## Tests

`tests/mail_guard_offline_test.sh` covers unit tests, CLI integration, 38
labeled fixtures, a 400-case fuzz, and a held-out set written after the
code was frozen. All data is synthetic, with reserved domains and
documentation IPs.

## Known gaps

Open redirects on reputable domains, QR-code-only lures, files inside
archives, HTML forms in the body, abuse of legitimate share services,
transposition typos (`exampel`), mailing lists that break DMARC (false
positive, no ARC evaluation), and no DKIM/SPF crypto. See the results
report for measured numbers.
