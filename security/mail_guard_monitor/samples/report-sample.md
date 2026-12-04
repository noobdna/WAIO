# MAIL GUARD monitor report

- mode: MONITOR_ONLY (no mail was deleted, moved, quarantined or forwarded)
- SPF/DKIM/DMARC: copied from receiver headers, NOT cryptographically verified
- messages: 38
- audit chain: OK

## Verdicts

| verdict | count |
|---|---|
| likely_malicious | 17 |
| suspicious | 8 |
| review | 1 |
| no_issue_detected | 10 |
| not_assessed | 2 |

## Findings

| finding | count |
|---|---|
| dkim_signature_absent | 18 |
| lookalike_domain | 11 |
| credential_lure_with_risk | 9 |
| dmarc_not_pass | 9 |
| return_path_misaligned | 9 |
| dmarc_fail | 7 |
| attachment_dangerous | 4 |
| dkim_d_misaligned | 4 |
| spf_fail | 4 |
| url_ip_literal | 4 |
| credential_lure_wording | 3 |
| no_trusted_auth_results | 3 |
| url_brand_impersonation | 3 |
| display_name_brand | 2 |
| dmarc_header_from_mismatch | 2 |
| dmarc_pass_without_alignment | 2 |
| forged_auth_results | 2 |
| url_script_scheme | 2 |
| attachment_double_extension | 1 |
| attachment_rtlo | 1 |
| bec_payment_request | 1 |
| boundary_ip_not_public | 1 |
| date_in_future | 1 |
| display_name_spoof | 1 |
| dkim_fail | 1 |
| empty_message | 1 |
| from_header_count | 1 |
| mime_defects | 1 |
| not_an_email | 1 |
| received_time_reversal | 1 |
| reply_to_divergent | 1 |
| spf_softfail | 1 |
| untrusted_auth_results_ignored | 1 |
| url_anchor_mismatch | 1 |
| url_obfuscated_slashes | 1 |
| url_punycode | 1 |
| url_shortener | 1 |
| url_userinfo | 1 |

## Messages

| seq | source | verdict | severity | top findings |
|---|---|---|---|---|
| 1 | E01_not_email.eml | not_assessed | medium | not_an_email |
| 2 | E02_empty.eml | not_assessed | medium | empty_message |
| 3 | E03_truncated_mime.eml | no_issue_detected | low | - |
| 4 | E04_raw_8bit_header.eml | review | medium | no_trusted_auth_results |
| 5 | L01_aligned_plain.eml | no_issue_detected | info | - |
| 6 | L02_esp_newsletter.eml | no_issue_detected | low | - |
| 7 | L03_iso2022jp.eml | no_issue_detected | info | - |
| 8 | L04_password_reset_ja.eml | no_issue_detected | info | - |
| 9 | L05_2fa_en.eml | no_issue_detected | info | - |
| 10 | L06_alt_base64_html.eml | no_issue_detected | info | - |
| 11 | L07_pdf_attachment.eml | no_issue_detected | info | - |
| 12 | L08_mailing_list.eml | suspicious | high | dmarc_fail, return_path_misaligned |
| 13 | L09_cp932.eml | no_issue_detected | info | - |
| 14 | L10_subdomain_sender.eml | no_issue_detected | info | - |
| 15 | P01_display_name_spoof.eml | likely_malicious | high | display_name_spoof, url_brand_impersonation, credential_lure_with_risk, display_name_brand |
| 16 | P02_forged_ar_below_boundary.eml | likely_malicious | critical | forged_auth_results, dmarc_fail, spf_fail, lookalike_domain, lookalike_domain, return_path_misaligned |
| 17 | P02b_forged_ar_direct_connect.eml | likely_malicious | critical | forged_auth_results, url_ip_literal, lookalike_domain, lookalike_domain, credential_lure_with_risk, no_trusted_auth_results |
| 18 | P03_untrusted_authserv.eml | likely_malicious | high | url_ip_literal, credential_lure_with_risk, no_trusted_auth_results |
| 19 | P04_anchor_mismatch.eml | likely_malicious | high | url_anchor_mismatch, lookalike_domain, credential_lure_with_risk |
| 20 | P05_userinfo_ip.eml | likely_malicious | high | url_userinfo, url_ip_literal, credential_lure_with_risk, display_name_brand |
| 21 | P06_backslash_url.eml | likely_malicious | high | dmarc_fail, spf_fail, url_brand_impersonation, return_path_misaligned, url_obfuscated_slashes |
| 22 | P07_punycode.eml | suspicious | high | credential_lure_with_risk, url_punycode |
| 23 | P08_shortener.eml | likely_malicious | high | dmarc_fail, credential_lure_with_risk, spf_softfail, return_path_misaligned, url_shortener |
| 24 | P09_double_ext.eml | likely_malicious | critical | attachment_double_extension, attachment_dangerous |
| 25 | P10_rtlo.eml | likely_malicious | critical | attachment_rtlo, attachment_dangerous |
| 26 | P11_html_attachment.eml | suspicious | high | attachment_dangerous |
| 27 | P12_bec_reply_to.eml | likely_malicious | high | lookalike_domain, lookalike_domain, bec_payment_request, reply_to_divergent |
| 28 | P13_boundary_private_ip.eml | likely_malicious | high | dmarc_fail, spf_fail, boundary_ip_not_public |
| 29 | P14_time_reversal.eml | likely_malicious | high | dmarc_fail, return_path_misaligned, received_time_reversal, date_in_future |
| 30 | P15_multiple_from.eml | likely_malicious | high | from_header_count, dmarc_header_from_mismatch, dmarc_pass_without_alignment, return_path_misaligned |
| 31 | P16_javascript_href.eml | suspicious | high | url_script_scheme |
| 32 | P17_data_href.eml | suspicious | high | url_script_scheme |
| 33 | P18_decimal_ip.eml | suspicious | high | url_ip_literal, credential_lure_with_risk |
| 34 | P19_envelope_spoof.eml | likely_malicious | high | dmarc_fail, spf_fail, dkim_fail, return_path_misaligned |
| 35 | P20_rakuten_ja.eml | suspicious | high | url_brand_impersonation, credential_lure_with_risk |
| 36 | P21_lookalike_full_auth.eml | likely_malicious | high | lookalike_domain, lookalike_domain, lookalike_domain |
| 37 | P22_svg_attachment.eml | suspicious | high | attachment_dangerous |
| 38 | P23_ar_header_from_mismatch.eml | likely_malicious | high | dmarc_header_from_mismatch, lookalike_domain, dmarc_pass_without_alignment, return_path_misaligned |
