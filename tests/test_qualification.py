import os
import unittest
from typing import ClassVar
from unittest import mock

from app.enrichment.enrichment import enrich_records
from app.qualification.qualification import (
    QualificationConfig,
    qualification_config_from_env,
    qualify_observable,
)


class QualificationTests(unittest.TestCase):
    observable: ClassVar[dict] = {"type": "ip", "normalized_value": "203.0.113.10"}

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


class QualificationConfigEnvTests(unittest.TestCase):
    observable: ClassVar[dict] = {"type": "ip", "normalized_value": "203.0.113.10"}

    def test_qualification_config_defaults_match_rule(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            config = qualification_config_from_env()

        self.assertEqual(
            (config.malicious_abuse_score, config.suspicious_abuse_score),
            (75, 25),
        )
        self.assertEqual(
            (config.malicious_vt_detections, config.suspicious_vt_detections),
            (3, 1),
        )
        self.assertEqual((config.rule_id, config.rule_version), ("R-IOC-01", "1.0"))

    def test_qualification_config_reads_env_overrides(self):
        overrides = {
            "QUALIFICATION_MALICIOUS_ABUSE_SCORE": "90",
            "QUALIFICATION_SUSPICIOUS_ABUSE_SCORE": "40",
            "QUALIFICATION_MALICIOUS_VT_DETECTIONS": "5",
            "QUALIFICATION_SUSPICIOUS_VT_DETECTIONS": "2",
            "QUALIFICATION_RULE_ID": "R-IOC-02",
            "QUALIFICATION_RULE_VERSION": "2.0",
        }
        with mock.patch.dict(os.environ, overrides, clear=True):
            config = qualification_config_from_env()

        self.assertEqual(config.malicious_abuse_score, 90)
        self.assertEqual(config.suspicious_abuse_score, 40)
        self.assertEqual(config.malicious_vt_detections, 5)
        self.assertEqual(config.suspicious_vt_detections, 2)
        self.assertEqual(config.rule_id, "R-IOC-02")
        self.assertEqual(config.rule_version, "2.0")

    def test_service_passes_configured_thresholds_to_qualification(self):
        class StubService:
            qualification_config = QualificationConfig(malicious_abuse_score=100)

            def enrich(self, observables):
                return [
                    {
                        "observable_id": item["id"],
                        "provider": "abuseipdb",
                        "status": "enriched",
                        "data": {"score": 75},
                    }
                    for item in observables
                ]

        record = {"observables": [dict(self.observable)]}
        records = enrich_records([record], StubService())

        qualification = records[0]["qualifications"][0]
        # score 75 : >= suspicious (25) mais < malicious personnalise (100).
        # Avec le seuil par defaut (75), la qualification serait malicious.
        self.assertEqual(qualification["classification"], "suspicious")


if __name__ == "__main__":
    unittest.main()
