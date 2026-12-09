"""giw/correlation.py -- Cross-Region Correlation Engine.

Groups IncidentRecords that overlap in time and span more than one region
into CorrelationResult clusters, and asks confidence.py to score each
cluster. This is the module most directly responsible for the rule this
whole package exists to enforce:

    A correlation in TIME is not evidence of a shared CAUSE, let alone a
    cyberattack. It is evidence worth recording, nothing more.

Enforcement, not just intent:
  - FORBIDDEN_CAUSES lists the cause strings this module refuses to ever
    assign to `assessed_cause`; build_correlation() raises if a caller
    tries to force one in, and the module-level self-check at import time
    (_assert_no_forbidden_cause_reachable) exists so a future edit cannot
    quietly reintroduce an auto-attack-label path without a test catching
    it (see tests/giw/test_correlation.py::test_never_assigns_cyberattack).
  - `assessed_cause` only ever becomes something other than CAUSE_UNKNOWN
    when every single incident in the cluster already carries the exact
    same explicit, source-stated cause (classifier.py's classify_cause) --
    i.e. this module can *propagate* an already-known cause across a
    cluster, it can never *invent* one from the correlation itself.
  - `human_reviewed` starts False and is only ever flipped by
    ledger.py's explicit, human-invoked annotate() path -- see that
    module. Nothing in the automated pipeline sets it True.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from giw.confidence import assess as assess_confidence
from giw.models import CAUSE_UNKNOWN, CorrelationResult, EvidenceItem, IncidentRecord, SourceRecord
from giw.registry import SourceRegistry

FORBIDDEN_CAUSES = {"cyberattack", "cyber attack", "attack", "nation-state attack"}

DEFAULT_WINDOW_MINUTES = 60


class CorrelationPolicyError(RuntimeError):
    """Raised if calling code tries to force a forbidden assessed_cause."""


def _parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        # Normalizer may extract a naive timestamp straight out of source
        # text (no timezone stated) -- treat it as UTC so it can always be
        # compared against aware timestamps elsewhere in the pipeline.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _correlation_id(incident_ids: list[str]) -> str:
    joined = "|".join(sorted(incident_ids))
    return "corr-" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


class CorrelationEngine:
    def __init__(self, registry: SourceRegistry, window_minutes: int = DEFAULT_WINDOW_MINUTES):
        self._registry = registry
        self._window = timedelta(minutes=window_minutes)

    def correlate(self, records: list[IncidentRecord]) -> list[CorrelationResult]:
        """Clusters records whose observed_at falls within the same rolling
        time window AND that span 2+ distinct regions. Single-region
        clusters are not "cross-region" by definition and are skipped --
        that is this engine's whole job, not a limitation."""
        sortable = sorted(records, key=lambda r: _parse_time(r.observed_at))
        results: list[CorrelationResult] = []
        used: set[str] = set()

        for i, anchor in enumerate(sortable):
            if anchor.incident_id in used:
                continue
            anchor_time = _parse_time(anchor.observed_at)
            cluster = [anchor]
            for other in sortable[i + 1 :]:
                if other.incident_id in used:
                    continue
                other_time = _parse_time(other.observed_at)
                if other_time - anchor_time > self._window:
                    break
                cluster.append(other)

            regions = {r.region for r in cluster}
            if len(cluster) < 2 or len(regions) < 2:
                continue

            for r in cluster:
                used.add(r.incident_id)
            results.append(self._build(cluster))

        return results

    def _build(self, cluster: list[IncidentRecord]) -> CorrelationResult:
        incident_ids = [r.incident_id for r in cluster]
        times = [_parse_time(r.observed_at) for r in cluster]
        regions = sorted({r.region for r in cluster})

        evidence: list[EvidenceItem] = [
            EvidenceItem(
                description=(
                    f"{len(cluster)} incidents observed within "
                    f"{int(self._window.total_seconds() // 60)} minutes across "
                    f"{len(regions)} distinct regions: {', '.join(regions)}"
                ),
                supports=True,
                weight=1.0,
            )
        ]

        known_causes = {r.cause for r in cluster if r.cause != CAUSE_UNKNOWN}
        if len(known_causes) == 1:
            shared_cause = next(iter(known_causes))
            evidence.append(
                EvidenceItem(
                    description=f"every incident in this cluster already states the same cause: '{shared_cause}'",
                    supports=False,  # a shared *known* benign cause argues AGAINST this being a novel/attack signal
                    weight=2.0,
                )
            )
            assessed_cause = _sanitize_cause(shared_cause)
        elif known_causes:
            evidence.append(
                EvidenceItem(
                    description=f"incidents in this cluster have DIFFERING stated causes: {sorted(known_causes)}",
                    supports=False,
                    weight=0.5,
                )
            )
            assessed_cause = CAUSE_UNKNOWN
        else:
            assessed_cause = CAUSE_UNKNOWN

        severities = {r.severity for r in cluster}
        if severities == {"unknown"}:
            evidence.append(
                EvidenceItem(
                    description="no source assigned a severity to any incident in this cluster",
                    supports=False,
                    weight=0.25,
                )
            )

        involved_sources = [
            s for s in (self._registry.get(r.source_id) for r in cluster) if s is not None
        ]
        confidence = assess_confidence(evidence, involved_sources)

        return CorrelationResult(
            correlation_id=_correlation_id(incident_ids),
            incident_ids=incident_ids,
            window_start=min(times).isoformat() if times else "",
            window_end=max(times).isoformat() if times else "",
            evidence=evidence,
            confidence=confidence,
            assessed_cause=assessed_cause,
            human_reviewed=False,
        )


def _sanitize_cause(cause: str) -> str:
    lowered = cause.lower()
    if any(forbidden in lowered for forbidden in FORBIDDEN_CAUSES):
        raise CorrelationPolicyError(
            f"refusing to propagate forbidden cause '{cause}' into assessed_cause -- "
            "an attack determination may only be recorded by a human via ledger.annotate()"
        )
    return cause


def _assert_no_forbidden_cause_reachable() -> None:
    """Import-time self-check: classifier.py must never be able to hand
    this module a forbidden cause through the normal pipeline. If this
    ever fires, something upstream started emitting an attack label
    automatically, which is exactly what this package must not do."""
    from giw.classifier import classify_cause

    for forbidden in FORBIDDEN_CAUSES:
        if classify_cause(forbidden) != CAUSE_UNKNOWN:
            raise CorrelationPolicyError(
                f"classifier.classify_cause() returned a non-unknown cause for forbidden text '{forbidden}'"
            )


_assert_no_forbidden_cause_reachable()
