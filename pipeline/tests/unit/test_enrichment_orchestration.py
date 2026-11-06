import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.enrichment import EnrichmentService, InMemoryEnrichmentCache, RateLimiter


class EnrichmentOrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.abuseipdb = Mock()
        self.virustotal = Mock()
        self.abuseipdb.check_ip.return_value = {
            "observable_id": 1,
            "provider": "abuseipdb",
            "status": "enriched",
            "data": {"score": 80},
            "cache_hit": False,
        }
        self.virustotal.check_ip.return_value = {
            "observable_id": 1,
            "provider": "virustotal",
            "status": "enriched",
            "data": {"malicious": 3},
            "cache_hit": False,
        }

    def test_cache_prevents_duplicate_provider_calls(self):
        service = EnrichmentService(self.abuseipdb, self.virustotal)
        observable = {"id": 1, "type": "ip", "normalized_value": "203.0.113.10"}

        first = service.enrich([observable])
        second = service.enrich([observable])

        self.assertEqual(len(first), 2)
        self.assertTrue(all(result["cache_hit"] for result in second))
        self.assertEqual(self.abuseipdb.check_ip.call_count, 1)
        self.assertEqual(self.virustotal.check_ip.call_count, 1)

    def test_rate_limit_returns_quota_status_without_calling_provider(self):
        limiter = RateLimiter({"abuseipdb": (0, 60)})
        service = EnrichmentService(
            self.abuseipdb,
            self.virustotal,
            rate_limiter=limiter,
        )

        result = service.enrich(
            [{"id": 1, "type": "ip", "normalized_value": "203.0.113.10"}]
        )

        self.assertEqual(result[0]["status"], "quota_reached")
        self.abuseipdb.check_ip.assert_not_called()

    def test_retries_error_and_prioritizes_hash_before_ip(self):
        self.virustotal.check_sha256.return_value = {
            "observable_id": 2,
            "provider": "virustotal",
            "status": "enriched",
            "data": {},
        }
        self.abuseipdb.check_ip.side_effect = [
            {"status": "error", "provider": "abuseipdb"},
            {"status": "enriched", "provider": "abuseipdb", "data": {}},
        ]
        service = EnrichmentService(
            self.abuseipdb,
            self.virustotal,
            cache=InMemoryEnrichmentCache(),
            retries=1,
        )
        observables = [
            {"id": 1, "type": "ip", "normalized_value": "203.0.113.10"},
            {"id": 2, "type": "sha256", "normalized_value": "a" * 64},
        ]

        results = service.enrich(observables)

        self.assertEqual(results[0]["observable_id"], 2)
        self.assertEqual(self.abuseipdb.check_ip.call_count, 2)


if __name__ == "__main__":
    unittest.main()
