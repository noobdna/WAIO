"""End-to-end MVP pipeline test using local fixture data only -- no network
access, per the GIW working rules ("tests run against mock/local data")."""

import tempfile
import unittest
from pathlib import Path

from giw.cli import run_pipeline
from giw.collector import LocalFixtureCollector
from giw.ledger import EvidenceLedger
from giw.models import CAUSE_UNKNOWN
from giw.registry import SourceRegistry

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "sample_items.json"
SEED_PATH = Path(__file__).resolve().parents[2] / "giw" / "config" / "sources_jp.json"


class TestPipelineIntegration(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmpdir.name) / "ledger.jsonl"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_full_pipeline_on_fixture(self):
        registry = SourceRegistry.load((SEED_PATH,))
        ledger = EvidenceLedger(self.ledger_path)
        raw_items = LocalFixtureCollector(FIXTURE_PATH).collect()

        exit_code = run_pipeline(raw_items, registry, ledger)
        self.assertEqual(exit_code, 0)

        incidents = ledger.read_incidents()
        correlations = ledger.read_correlations()

        # 5 raw items in the fixture -> 5 normalized incidents.
        self.assertEqual(len(incidents), 5)

        # Two correlation clusters expected: the 09:00 outage pair
        # (jp-jpcert + cloud-aws-health, cause unknown) and the 14:00
        # maintenance pair (ntt-east + kddi, shared stated cause). The
        # lone 10/20 IPA advisory must not be forced into either cluster.
        self.assertEqual(len(correlations), 2)

        causes = sorted(c["assessed_cause"] for c in correlations)
        self.assertIn(CAUSE_UNKNOWN, causes)
        self.assertTrue(any("maintenance" in c for c in causes))

        # Nothing in a full pipeline run may ever produce an attack label.
        for c in correlations:
            self.assertNotIn("attack", c["assessed_cause"].lower())
        for i in incidents:
            self.assertNotEqual(i["category"], "cyberattack")


if __name__ == "__main__":
    unittest.main()
