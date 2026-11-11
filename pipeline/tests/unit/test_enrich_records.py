import sys
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from enrichment import enrich_records
from miel.enrichment import EnrichmentService


def _record(ip: str) -> dict:
    return {"observables": [{"type": "ip", "value": ip, "normalized_value": ip}]}


def test_records_get_enrichments_and_qualifications_with_cache_across_records():
    abuseipdb = Mock()
    virustotal = Mock()
    abuseipdb.check_ip.side_effect = lambda oid, value: {
        "observable_id": oid, "provider": "abuseipdb", "status": "enriched",
        "data": {"score": 90}, "cache_hit": False,
    }
    virustotal.check_ip.side_effect = lambda oid, value: {
        "observable_id": oid, "provider": "virustotal", "status": "enriched",
        "data": {"malicious": 0}, "cache_hit": False,
    }
    service = EnrichmentService(abuseipdb, virustotal)
    # Same attacker IP in two records (brute force): second must hit the cache.
    records = [_record("203.0.113.10"), _record("203.0.113.10")]

    enrich_records(records, service)

    assert abuseipdb.check_ip.call_count == 1
    for record in records:
        assert len(record["enrichments"]) == 2
        assert record["qualifications"][0]["classification"] == "malicious"
        assert record["qualifications"][0]["evidence"]["abuseipdb_score"] == 90


def test_record_without_observables_gets_empty_lists():
    service = EnrichmentService(Mock(), Mock())
    records = [{"observables": []}]

    enrich_records(records, service)

    assert records[0]["enrichments"] == []
    assert records[0]["qualifications"] == []
