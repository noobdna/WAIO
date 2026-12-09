import unittest

from giw.classifier import (
    CATEGORY_ADVISORY,
    CATEGORY_CYBERATTACK,
    CATEGORY_MAINTENANCE,
    CATEGORY_OUTAGE,
    CATEGORY_UNCLASSIFIED,
    classify_category,
    classify_cause,
)
from giw.models import CAUSE_UNKNOWN, IncidentRecord
from giw.classifier import Classifier


class TestClassifyCategory(unittest.TestCase):
    def test_outage_keyword(self):
        self.assertEqual(classify_category("Service outage detected"), CATEGORY_OUTAGE)
        self.assertEqual(classify_category("障害が発生しました"), CATEGORY_OUTAGE)

    def test_maintenance_keyword(self):
        self.assertEqual(classify_category("定期点検のため停止します"), CATEGORY_MAINTENANCE)

    def test_attack_adjacent_keyword_never_becomes_cyberattack(self):
        result = classify_category("不正アクセスの可能性について調査中です")
        self.assertNotEqual(result, CATEGORY_CYBERATTACK)
        self.assertEqual(result, CATEGORY_ADVISORY)

    def test_exploit_keyword_never_becomes_cyberattack(self):
        result = classify_category("A new exploit targeting this vulnerability has been observed")
        self.assertNotEqual(result, CATEGORY_CYBERATTACK)
        self.assertEqual(result, CATEGORY_ADVISORY)

    def test_unrelated_text_is_unclassified(self):
        self.assertEqual(classify_category("本日のお知らせ"), CATEGORY_UNCLASSIFIED)

    def test_category_cyberattack_constant_is_unreachable_via_classify_category(self):
        # Even a maximally attack-flavored string must never come back as
        # CATEGORY_CYBERATTACK from this function.
        aggressive_strings = [
            "cyberattack confirmed nation-state APT",
            "we are under attack",
            "大規模な攻撃を受けています",
        ]
        for s in aggressive_strings:
            self.assertNotEqual(classify_category(s), CATEGORY_CYBERATTACK)


class TestClassifyCause(unittest.TestCase):
    def test_explicit_maintenance_cause(self):
        self.assertIn("maintenance", classify_cause("scheduled maintenance tonight"))

    def test_explicit_jp_maintenance_cause(self):
        self.assertIn("maintenance", classify_cause("定期点検のお知らせ"))

    def test_no_stated_cause_is_unknown(self):
        self.assertEqual(classify_cause("service outage, cause under investigation"), CAUSE_UNKNOWN)

    def test_attack_claim_never_becomes_a_classified_cause(self):
        # classify_cause only recognizes benign, source-stated causes --
        # an attack claim in the text must stay CAUSE_UNKNOWN here.
        self.assertEqual(classify_cause("this was a confirmed cyberattack"), CAUSE_UNKNOWN)


class TestClassifierIntegration(unittest.TestCase):
    def test_classify_sets_fields_on_record(self):
        record = IncidentRecord(
            incident_id="x",
            source_id="jp-jpcert",
            region="jp-national",
            observed_at="2026-11-03T09:00:00+00:00",
            collected_at="2026-11-03T09:01:00+00:00",
            title="障害が発生しました",
        )
        Classifier().classify(record)
        self.assertEqual(record.category, CATEGORY_OUTAGE)
        self.assertEqual(record.cause, CAUSE_UNKNOWN)
        self.assertEqual(record.severity, "medium")


if __name__ == "__main__":
    unittest.main()
