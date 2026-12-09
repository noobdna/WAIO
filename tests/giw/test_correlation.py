import unittest
from pathlib import Path

from giw.correlation import CorrelationEngine, CorrelationPolicyError, _sanitize_cause
from giw.models import CAUSE_UNKNOWN, IncidentRecord
from giw.registry import SourceRegistry

SEED_PATH = Path(__file__).resolve().parents[2] / "giw" / "config" / "sources_jp.json"


def _record(source_id, region, observed_at, cause=CAUSE_UNKNOWN, severity="unknown", idx=0):
    return IncidentRecord(
        incident_id=f"inc-{idx}",
        source_id=source_id,
        region=region,
        observed_at=observed_at,
        collected_at=observed_at,
        title=f"title {idx}",
        category="outage",
        cause=cause,
        severity=severity,
    )


class TestCorrelationEngine(unittest.TestCase):
    def setUp(self):
        self.registry = SourceRegistry.load((SEED_PATH,))
        self.engine = CorrelationEngine(self.registry, window_minutes=60)

    def test_cross_region_within_window_correlates(self):
        records = [
            _record("jp-jpcert", "jp-national", "2026-11-03T09:00:00+00:00", idx=0),
            _record("cloud-aws-health", "overseas:global", "2026-11-03T09:10:00+00:00", idx=1),
        ]
        results = self.engine.correlate(records)
        self.assertEqual(len(results), 1)
        self.assertEqual(len(results[0].incident_ids), 2)

    def test_same_region_does_not_correlate(self):
        records = [
            _record("jp-jpcert", "jp-national", "2026-11-03T09:00:00+00:00", idx=0),
            _record("jp-ipa", "jp-national", "2026-11-03T09:10:00+00:00", idx=1),
        ]
        results = self.engine.correlate(records)
        self.assertEqual(len(results), 0)

    def test_outside_window_does_not_correlate(self):
        records = [
            _record("jp-jpcert", "jp-national", "2026-11-03T09:00:00+00:00", idx=0),
            _record("cloud-aws-health", "overseas:global", "2026-11-03T12:00:00+00:00", idx=1),
        ]
        results = self.engine.correlate(records)
        self.assertEqual(len(results), 0)

    def test_assessed_cause_stays_unknown_when_causes_unknown(self):
        records = [
            _record("jp-jpcert", "jp-national", "2026-11-03T09:00:00+00:00", idx=0),
            _record("cloud-aws-health", "overseas:global", "2026-11-03T09:10:00+00:00", idx=1),
        ]
        results = self.engine.correlate(records)
        self.assertEqual(results[0].assessed_cause, CAUSE_UNKNOWN)

    def test_shared_benign_cause_propagates(self):
        records = [
            _record(
                "telecom-ntt-east",
                "jp-east",
                "2026-11-03T14:00:00+00:00",
                cause="scheduled maintenance (source-stated, 定期点検)",
                idx=0,
            ),
            _record(
                "telecom-kddi",
                "jp-national",
                "2026-11-03T14:05:00+00:00",
                cause="scheduled maintenance (source-stated, 定期点検)",
                idx=1,
            ),
        ]
        results = self.engine.correlate(records)
        self.assertEqual(len(results), 1)
        self.assertIn("maintenance", results[0].assessed_cause)

    def test_differing_causes_stay_unknown(self):
        records = [
            _record(
                "telecom-ntt-east",
                "jp-east",
                "2026-11-03T14:00:00+00:00",
                cause="scheduled maintenance (source-stated, 定期点検)",
                idx=0,
            ),
            _record(
                "telecom-kddi",
                "jp-national",
                "2026-11-03T14:05:00+00:00",
                cause="power outage (source-stated, 停電)",
                idx=1,
            ),
        ]
        results = self.engine.correlate(records)
        self.assertEqual(results[0].assessed_cause, CAUSE_UNKNOWN)

    def test_human_reviewed_defaults_false(self):
        records = [
            _record("jp-jpcert", "jp-national", "2026-11-03T09:00:00+00:00", idx=0),
            _record("cloud-aws-health", "overseas:global", "2026-11-03T09:10:00+00:00", idx=1),
        ]
        results = self.engine.correlate(records)
        self.assertFalse(results[0].human_reviewed)

    def test_never_assigns_cyberattack(self):
        """The one test this module exists to never regress: no matter
        what cause records carry, build_correlation()/_sanitize_cause()
        must refuse to let a forbidden cause through automatically."""
        for forbidden in ("cyberattack", "Cyber Attack", "nation-state attack"):
            with self.assertRaises(CorrelationPolicyError):
                _sanitize_cause(forbidden)

    def test_sanitize_cause_allows_benign_causes(self):
        self.assertEqual(_sanitize_cause("scheduled maintenance"), "scheduled maintenance")


if __name__ == "__main__":
    unittest.main()
