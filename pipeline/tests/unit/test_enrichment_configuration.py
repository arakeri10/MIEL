import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from enrichment import initialize_service


class EnrichmentConfigurationTests(unittest.TestCase):
    def test_initialize_service_reads_cache_retry_and_quota_settings(self):
        with patch.dict(
            "os.environ",
            {
                "ABUSEIPDB_API_KEY": "abuse-key",
                "VIRUSTOTAL_API_KEY": "vt-key",
                "ENRICHMENT_CACHE_TTL_SECONDS": "120",
                "ENRICHMENT_RETRIES": "2",
                "VIRUSTOTAL_REQUESTS_PER_MINUTE": "4",
                "ABUSEIPDB_REQUESTS_PER_DAY": "1000",
            },
        ):
            service = initialize_service()

        self.assertEqual(service.cache.ttl_seconds, 120)
        self.assertEqual(service.retries, 2)
        self.assertEqual(service.rate_limiter.limits["virustotal"], (4, 60))
        self.assertEqual(
            service.rate_limiter.limits["abuseipdb"],
            (1000, 24 * 60 * 60),
        )


if __name__ == "__main__":
    unittest.main()
