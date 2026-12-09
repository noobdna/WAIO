"""giw -- WAIO Global Incident Watch (MVP).

Independent, read-only intelligence module that watches PUBLIC, OFFICIAL
status/incident sources (Japanese municipal official sites, JPCERT/CC, IPA,
and major cloud/telecom provider status pages) and looks for incidents that
happen to overlap in time and region.

Hard rule, enforced in code (see classifier.py and correlation.py), not just
in documentation: this module NEVER labels a set of simultaneous outages as
a cyberattack on its own. A coincidence in timing is evidence, not a
conclusion. Every correlation result carries both supporting and
counter-evidence plus a numeric confidence score, and an unexplained cause
is always recorded as "unknown" rather than guessed.

This package makes no outbound network calls other than read-only HTTP GET
requests to sources explicitly listed in giw/config/sources_jp.json (see
collector.py). It never performs automated blocking, remediation, or
third-party notification -- see giw/SECURITY.md.
"""

__version__ = "0.1.0-mvp"
