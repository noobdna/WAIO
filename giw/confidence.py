"""giw/confidence.py -- Confidence Assessment.

Produces a 0.0-1.0 score plus a human-readable rationale for a
CorrelationResult, from its evidence list and the reliability of the
sources involved. This is deliberately a simple, explainable weighted sum
-- not a black-box model -- so every score can be justified line by line
in an incident review.

Confidence here answers "how confident are we that these incidents are
genuinely related in time/region", NOT "how confident are we that this is
a cyberattack". Those are different questions; see correlation.py and
classifier.py for why GIW never collapses them into one.
"""

from __future__ import annotations

from giw.models import ConfidenceAssessment, EvidenceItem, SourceRecord

# Counter-evidence is weighted more heavily than supporting evidence by
# design: a single confirmed "this was scheduled maintenance" counter-fact
# should dominate several weak timing coincidences.
_COUNTER_EVIDENCE_MULTIPLIER = 1.5
_MAX_SOURCE_COUNT_BONUS = 0.3
_PER_EXTRA_SOURCE_BONUS = 0.075


def assess(
    evidence: list[EvidenceItem],
    involved_sources: list[SourceRecord],
) -> ConfidenceAssessment:
    rationale: list[str] = []
    caveats: list[str] = []

    support_weight = sum(e.weight for e in evidence if e.supports)
    counter_weight = sum(e.weight for e in evidence if not e.supports) * _COUNTER_EVIDENCE_MULTIPLIER

    if support_weight:
        rationale.append(f"supporting evidence weight = {support_weight:.2f}")
    if counter_weight:
        rationale.append(f"counter-evidence weight (x{_COUNTER_EVIDENCE_MULTIPLIER}) = {counter_weight:.2f}")

    net = support_weight - counter_weight
    if net <= 0:
        score = 0.0
        if counter_weight > 0:
            caveats.append("counter-evidence outweighs supporting evidence")
        return ConfidenceAssessment(score=score, rationale=rationale, caveats=caveats)

    # Normalize the net support with a saturating curve so a handful of
    # strong, reliable sources doesn't blow past 1.0, and reliability of
    # the sources involved scales the result -- unreliable sources
    # corroborating each other should not look as strong as a couple of
    # highly reliable ones.
    avg_reliability = (
        sum(s.reliability for s in involved_sources) / len(involved_sources)
        if involved_sources
        else 0.5
    )
    rationale.append(f"average source reliability = {avg_reliability:.2f}")

    base = net / (net + 1.0)  # saturates toward 1.0 as net grows
    source_count_bonus = min(
        _MAX_SOURCE_COUNT_BONUS, max(0, len(involved_sources) - 1) * _PER_EXTRA_SOURCE_BONUS
    )
    if source_count_bonus:
        rationale.append(
            f"independent-source corroboration bonus = {source_count_bonus:.2f} "
            f"({len(involved_sources)} distinct sources)"
        )

    score = min(1.0, base * avg_reliability + source_count_bonus)

    if len(involved_sources) < 2:
        caveats.append("only one source involved -- no independent corroboration")
    if score < 0.5:
        caveats.append("below 0.5: treat as a weak signal, not a finding")

    return ConfidenceAssessment(score=round(score, 3), rationale=rationale, caveats=caveats)
