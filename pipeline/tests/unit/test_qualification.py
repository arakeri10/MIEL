import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.qualification import QualificationConfig, qualify_observable


class QualificationTests(unittest.TestCase):
    observable = {"type": "ip", "normalized_value": "203.0.113.10"}

    def test_abuse_score_qualifies_malicious(self):
        result = qualify_observable(
            self.observable,
            [{"provider": "abuseipdb", "status": "enriched", "data": {"score": 75}}],
        )

        self.assertEqual(result["classification"], "malicious")
        self.assertEqual(result["rule_version"], "1.0")

    def test_virus_total_detections_qualify_suspicious(self):
        result = qualify_observable(
            self.observable,
            [{"provider": "virustotal", "status": "enriched", "data": {"malicious": 2}}],
        )

        self.assertEqual(result["classification"], "suspicious")

    def test_unknown_ignores_non_final_enrichments(self):
        result = qualify_observable(
            self.observable,
            [{"provider": "abuseipdb", "status": "quota_reached", "data": {"score": 100}}],
            QualificationConfig(rule_version="2.0"),
        )

        self.assertEqual(result["classification"], "unknown")
        self.assertEqual(result["rule_version"], "2.0")


if __name__ == "__main__":
    unittest.main()
