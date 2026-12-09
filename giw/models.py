"""giw/models.py -- shared data model for the Global Incident Watch pipeline.

Every stage (collector -> normalizer -> classifier -> correlation ->
ledger) passes data around as these dataclasses so each stage has one,
unambiguous schema to read and write. Nothing here performs I/O; this is
pure data + the small amount of validation needed to keep "unknown" an
explicit, first-class value rather than None/missing.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Optional

# Causes are deliberately an open set of strings, not an enum, because new
# legitimate explanations (e.g. a new category of maintenance window) must
# be addable without a code change. "unknown" is the only value this module
# is allowed to default to when it has not been told otherwise -- nothing
# in this package may write "cyberattack" except a human, via the evidence
# ledger's manual annotation path (see ledger.py: EvidenceLedger.annotate).
CAUSE_UNKNOWN = "unknown"


@dataclass(frozen=True)
class SourceRecord:
    """One entry from the Official Source Registry (see registry.py)."""

    source_id: str
    name: str
    url: str
    kind: str  # "municipal" | "jpcert" | "ipa" | "cloud_status" | "telecom_status"
    region: str  # e.g. "jp-tokyo", "jp-osaka", "jp-national", "overseas:<code>"
    reliability: float  # 0.0-1.0, how much weight this source gets in confidence scoring
    official: bool = True
    notes: str = ""


@dataclass
class RawItem:
    """Exactly what a Collector returns, before normalization.

    Deliberately a thin, generic bag of fields -- the Normalizer is the only
    place that is allowed to interpret `raw_text`/`raw_payload` into the
    structured IncidentRecord fields below.
    """

    source_id: str
    fetched_at: str  # ISO-8601 UTC
    url: str
    title: str
    raw_text: str
    raw_payload: Optional[dict] = None


@dataclass
class IncidentRecord:
    """A normalized incident/outage observation from a single source."""

    incident_id: str
    source_id: str
    region: str
    observed_at: str  # ISO-8601 UTC, when the source says the incident started/was noticed
    collected_at: str  # ISO-8601 UTC, when GIW fetched it
    title: str
    category: str = "unclassified"  # e.g. "outage", "maintenance", "advisory", "unclassified"
    cause: str = CAUSE_UNKNOWN  # free text; CAUSE_UNKNOWN unless a source explicitly states one
    severity: str = "unknown"  # "low" | "medium" | "high" | "unknown"
    url: str = ""
    raw_item_hash: str = ""

    @staticmethod
    def make_id(source_id: str, observed_at: str, title: str) -> str:
        digest = hashlib.sha256(f"{source_id}|{observed_at}|{title}".encode("utf-8")).hexdigest()
        return f"giw-{digest[:16]}"


@dataclass
class EvidenceItem:
    """One piece of evidence for-or-against a correlation hypothesis.

    `supports` is True for evidence that strengthens the "these incidents
    are related" hypothesis, False for evidence that weakens it (e.g. "one
    of the two outages was a pre-announced maintenance window"). Both kinds
    are always kept side by side -- see correlation.py.
    """

    description: str
    supports: bool
    source_id: str = ""
    weight: float = 1.0


@dataclass
class ConfidenceAssessment:
    """Output of confidence.py: a score plus the reasons behind it."""

    score: float  # 0.0-1.0
    rationale: list[str] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)


@dataclass
class CorrelationResult:
    """A cluster of IncidentRecords that overlap in time/region.

    This is a HYPOTHESIS, not a verdict. `assessed_cause` defaults to
    CAUSE_UNKNOWN and this module never promotes it to a cyberattack
    determination on its own -- see correlation.py's module docstring and
    classifier.py's CATEGORY_CYBERATTACK guard.
    """

    correlation_id: str
    incident_ids: list[str]
    window_start: str
    window_end: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    confidence: Optional[ConfidenceAssessment] = None
    assessed_cause: str = CAUSE_UNKNOWN
    human_reviewed: bool = False
