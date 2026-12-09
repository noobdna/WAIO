import unittest

from giw.confidence import assess
from giw.models import EvidenceItem, SourceRecord


def _source(reliability: float, source_id: str = "s") -> SourceRecord:
    return SourceRecord(
        source_id=source_id,
        name=source_id,
        url="https://example.org/",
        kind="ipa",
        region="jp-national",
        reliability=reliability,
    )


class TestConfidenceAssessment(unittest.TestCase):
    def test_no_evidence_is_zero(self):
        result = assess([], [])
        self.assertEqual(result.score, 0.0)

    def test_pure_support_gives_positive_score(self):
        evidence = [EvidenceItem(description="timing overlap", supports=True, weight=1.0)]
        result = assess(evidence, [_source(0.9)])
        self.assertGreater(result.score, 0.0)

    def test_counter_evidence_reduces_score(self):
        evidence_support_only = [EvidenceItem(description="timing overlap", supports=True, weight=1.0)]
        evidence_with_counter = evidence_support_only + [
            EvidenceItem(description="one was scheduled maintenance", supports=False, weight=1.0)
        ]
        high = assess(evidence_support_only, [_source(0.9)])
        low = assess(evidence_with_counter, [_source(0.9)])
        self.assertLess(low.score, high.score)

    def test_strong_counter_evidence_can_zero_out_score(self):
        evidence = [
            EvidenceItem(description="timing overlap", supports=True, weight=1.0),
            EvidenceItem(description="confirmed benign cause for all incidents", supports=False, weight=5.0),
        ]
        result = assess(evidence, [_source(0.9)])
        self.assertEqual(result.score, 0.0)
        self.assertTrue(any("outweighs" in c for c in result.caveats))

    def test_more_independent_sources_increase_score(self):
        evidence = [EvidenceItem(description="timing overlap", supports=True, weight=1.0)]
        two_sources = assess(evidence, [_source(0.8, "a"), _source(0.8, "b")])
        three_sources = assess(evidence, [_source(0.8, "a"), _source(0.8, "b"), _source(0.8, "c")])
        self.assertGreaterEqual(three_sources.score, two_sources.score)

    def test_score_never_exceeds_one(self):
        evidence = [EvidenceItem(description="x", supports=True, weight=1000.0)]
        result = assess(evidence, [_source(1.0, "a"), _source(1.0, "b"), _source(1.0, "c")])
        self.assertLessEqual(result.score, 1.0)

    def test_single_source_caveat_present(self):
        evidence = [EvidenceItem(description="timing overlap", supports=True, weight=1.0)]
        result = assess(evidence, [_source(0.9)])
        self.assertTrue(any("one source" in c for c in result.caveats))


if __name__ == "__main__":
    unittest.main()
