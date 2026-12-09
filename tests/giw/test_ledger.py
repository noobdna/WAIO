import json
import tempfile
import unittest
from pathlib import Path

from giw.ledger import EvidenceLedger, LedgerPolicyError
from giw.models import CAUSE_UNKNOWN, ConfidenceAssessment, CorrelationResult, IncidentRecord


def _incident(idx=0):
    return IncidentRecord(
        incident_id=f"inc-{idx}",
        source_id="jp-jpcert",
        region="jp-national",
        observed_at="2026-11-03T09:00:00+00:00",
        collected_at="2026-11-03T09:01:00+00:00",
        title="example",
    )


class TestEvidenceLedger(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tmpdir.name) / "ledger.jsonl"
        self.ledger = EvidenceLedger(self.path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_record_incident_is_readable(self):
        self.ledger.record_incident(_incident())
        incidents = self.ledger.read_incidents()
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["incident_id"], "inc-0")

    def test_record_correlation_is_readable(self):
        correlation = CorrelationResult(
            correlation_id="corr-1",
            incident_ids=["inc-0", "inc-1"],
            window_start="2026-11-03T09:00:00+00:00",
            window_end="2026-11-03T09:10:00+00:00",
            confidence=ConfidenceAssessment(score=0.5),
            assessed_cause=CAUSE_UNKNOWN,
        )
        self.ledger.record_correlation(correlation)
        correlations = self.ledger.read_correlations()
        self.assertEqual(len(correlations), 1)
        self.assertEqual(correlations[0]["assessed_cause"], CAUSE_UNKNOWN)

    def test_append_only_never_rewrites_existing_lines(self):
        self.ledger.record_incident(_incident(0))
        before = self.path.read_text(encoding="utf-8")
        self.ledger.record_incident(_incident(1))
        after = self.path.read_text(encoding="utf-8")
        self.assertTrue(after.startswith(before))

    def test_annotate_requires_reviewer(self):
        with self.assertRaises(LedgerPolicyError):
            self.ledger.annotate(target_id="inc-0", reviewer="", cause="scheduled maintenance")

    def test_annotate_records_attack_label_flag(self):
        self.ledger.annotate(
            target_id="inc-0",
            reviewer="human.analyst",
            cause="cyberattack",
            note="confirmed out-of-band by CSIRT",
        )
        annotations = self.ledger.read_annotations("inc-0")
        self.assertEqual(len(annotations), 1)
        self.assertTrue(annotations[0]["is_attack_label"])
        self.assertEqual(annotations[0]["reviewer"], "human.analyst")

    def test_annotate_without_cause_is_a_plain_note(self):
        self.ledger.annotate(target_id="inc-0", reviewer="human.analyst", note="looked into this, inconclusive")
        annotations = self.ledger.read_annotations("inc-0")
        self.assertEqual(len(annotations), 1)
        self.assertNotIn("cause", annotations[0])

    def test_no_networking_imports_in_ledger_module(self):
        import giw.ledger as ledger_module

        source = Path(ledger_module.__file__).read_text(encoding="utf-8")
        for forbidden in ("import urllib", "import socket", "import http", "import requests"):
            self.assertNotIn(forbidden, source, f"ledger.py must not import {forbidden!r}")

    def test_read_all_lines_are_valid_json(self):
        self.ledger.record_incident(_incident(0))
        self.ledger.record_incident(_incident(1))
        lines = self.path.read_text(encoding="utf-8").strip().split("\n")
        for line in lines:
            json.loads(line)  # raises if not valid JSON


if __name__ == "__main__":
    unittest.main()
