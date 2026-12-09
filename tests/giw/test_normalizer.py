import unittest
from pathlib import Path

from giw.models import CAUSE_UNKNOWN, RawItem
from giw.normalizer import Normalizer
from giw.registry import SourceRegistry

SEED_PATH = Path(__file__).resolve().parents[2] / "giw" / "config" / "sources_jp.json"


class TestNormalizer(unittest.TestCase):
    def setUp(self):
        self.registry = SourceRegistry.load((SEED_PATH,))
        self.normalizer = Normalizer(self.registry)

    def test_extracts_iso_timestamp(self):
        raw = RawItem(
            source_id="jp-jpcert",
            fetched_at="2026-11-03T09:05:00+00:00",
            url="https://www.jpcert.or.jp/",
            title="Example",
            raw_text="incident started 2026-11-03T09:00:00",
        )
        record = self.normalizer.normalize(raw)
        self.assertEqual(record.observed_at, "2026-11-03T09:00:00")

    def test_extracts_japanese_timestamp(self):
        raw = RawItem(
            source_id="jp-jpcert",
            fetched_at="2026-11-03T09:05:00+00:00",
            url="https://www.jpcert.or.jp/",
            title="Example",
            raw_text="2026年11月3日 9時0分 に発生",
        )
        record = self.normalizer.normalize(raw)
        self.assertTrue(record.observed_at.startswith("2026-11-03T09:00:00"))

    def test_falls_back_to_fetched_at_when_no_timestamp_found(self):
        raw = RawItem(
            source_id="jp-jpcert",
            fetched_at="2026-11-03T09:05:00+00:00",
            url="https://www.jpcert.or.jp/",
            title="Example",
            raw_text="no timestamp here at all",
        )
        record = self.normalizer.normalize(raw)
        self.assertEqual(record.observed_at, "2026-11-03T09:05:00+00:00")

    def test_region_comes_from_registry(self):
        raw = RawItem(
            source_id="cloud-aws-health",
            fetched_at="2026-11-03T09:05:00+00:00",
            url="https://health.aws.amazon.com/health/status",
            title="Example",
            raw_text="outage",
        )
        record = self.normalizer.normalize(raw)
        self.assertEqual(record.region, "overseas:global")

    def test_cause_defaults_to_unknown(self):
        raw = RawItem(
            source_id="jp-jpcert",
            fetched_at="2026-11-03T09:05:00+00:00",
            url="https://www.jpcert.or.jp/",
            title="Example",
            raw_text="something happened",
        )
        record = self.normalizer.normalize(raw)
        self.assertEqual(record.cause, CAUSE_UNKNOWN)

    def test_ids_are_deterministic_for_same_input(self):
        raw = RawItem(
            source_id="jp-jpcert",
            fetched_at="2026-11-03T09:05:00+00:00",
            url="https://www.jpcert.or.jp/",
            title="Same title",
            raw_text="2026-11-03T09:00:00",
        )
        a = self.normalizer.normalize(raw)
        b = self.normalizer.normalize(raw)
        self.assertEqual(a.incident_id, b.incident_id)


if __name__ == "__main__":
    unittest.main()
