"""security/mail_guard_offline -- WAIO MAIL GUARD offline analyzer (WAIO-MG-001).

A regular package so its generic module names (dkim, spf, dmarc, transport,
...) are only reachable as mail_guard_offline.<name> and never shadow, or
get shadowed by, installed packages. The CLI is mgo.py next to this file.
"""
