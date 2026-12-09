"""giw/classifier.py -- Incident Classifier.

Assigns `category` and `severity` to an IncidentRecord using simple,
auditable keyword rules. This module has exactly one hard rule that is
enforced in code, not just policy:

    CATEGORY_CYBERATTACK is NEVER assigned automatically by this module,
    under any keyword match. It only exists as a value a human can write
    via the Evidence Ledger's manual annotation path (ledger.py). See
    classify_category()'s final line -- a keyword match that looks
    attack-related is downgraded to CATEGORY_ADVISORY ("worth a human
    look") rather than CATEGORY_CYBERATTACK.

`cause` is left exactly as the Normalizer set it (CAUSE_UNKNOWN) unless
the raw text contains an explicit, unambiguous statement of cause from the
source itself (e.g. an official "scheduled maintenance" or "fiber cut"
notice) -- never inferred from correlation with other incidents. That
inference step belongs to correlation.py, and even there it only ever
produces a hypothesis with evidence/counter-evidence, never a verdict.
"""

from __future__ import annotations

from giw.models import CAUSE_UNKNOWN, IncidentRecord

CATEGORY_OUTAGE = "outage"
CATEGORY_MAINTENANCE = "maintenance"
CATEGORY_ADVISORY = "advisory"
CATEGORY_UNCLASSIFIED = "unclassified"
CATEGORY_CYBERATTACK = "cyberattack"  # never assigned by this module -- see module docstring

_OUTAGE_KEYWORDS = ("outage", "down", "障害", "停止", "不通", "service disruption")
_MAINTENANCE_KEYWORDS = ("maintenance", "scheduled", "メンテナンス", "定期点検", "計画停止")
_ADVISORY_KEYWORDS_ATTACK_ADJACENT = (
    "vulnerability",
    "exploit",
    "unauthorized access",
    "脆弱性",
    "不正アクセス",
    "攻撃",
    "attack",
)

_MAINTENANCE_CAUSE_KEYWORDS = (
    ("scheduled maintenance", "scheduled maintenance (source-stated)"),
    ("定期点検", "scheduled maintenance (source-stated, 定期点検)"),
    ("fiber cut", "physical fiber cut (source-stated)"),
    ("光ファイバ", "physical fiber issue (source-stated)"),
    ("power outage", "power outage (source-stated)"),
    ("停電", "power outage (source-stated, 停電)"),
)


def classify_category(text: str) -> str:
    lowered = text.lower()

    if any(kw in text or kw.lower() in lowered for kw in _MAINTENANCE_KEYWORDS):
        return CATEGORY_MAINTENANCE

    if any(kw in text or kw.lower() in lowered for kw in _ADVISORY_KEYWORDS_ATTACK_ADJACENT):
        # Deliberately NOT CATEGORY_CYBERATTACK. A keyword match is a
        # reason for a human to look, not a determination. See module
        # docstring.
        return CATEGORY_ADVISORY

    if any(kw in text or kw.lower() in lowered for kw in _OUTAGE_KEYWORDS):
        return CATEGORY_OUTAGE

    return CATEGORY_UNCLASSIFIED


def classify_cause(text: str) -> str:
    """Only ever returns a specific cause if the source text states one
    explicitly. Everything else stays CAUSE_UNKNOWN."""
    for keyword, cause_label in _MAINTENANCE_CAUSE_KEYWORDS:
        if keyword in text or keyword.lower() in text.lower():
            return cause_label
    return CAUSE_UNKNOWN


def classify_severity(category: str) -> str:
    if category == CATEGORY_OUTAGE:
        return "medium"
    if category == CATEGORY_ADVISORY:
        return "medium"
    if category == CATEGORY_MAINTENANCE:
        return "low"
    return "unknown"


class Classifier:
    def classify(self, record: IncidentRecord) -> IncidentRecord:
        text = f"{record.title}"
        category = classify_category(text)
        record.category = category
        record.cause = classify_cause(text)
        record.severity = classify_severity(category)
        return record

    def classify_all(self, records: list[IncidentRecord]) -> list[IncidentRecord]:
        return [self.classify(r) for r in records]
