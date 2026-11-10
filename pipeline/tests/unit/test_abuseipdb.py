import sys
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.enrichment.providers.abuseipdb import AbuseIPDBClient


def test_check_ip_returns_normalized_data():
    session = Mock()
    response = Mock()
    response.status_code = 200
    response.json.return_value = {
        "data": {
            "abuseConfidenceScore": 75,
            "totalReports": 12,
            "countryCode": "FR",
            "isp": "Example ISP",
            "usageType": "Data Center",
            "domain": "example.com",
            "lastReportedAt": "2026-11-04T10:00:00+00:00",
        }
    }
    session.get.return_value = response

    client = AbuseIPDBClient(
        api_key="test-key",
        session=session,
    )

    result = client.check_ip(
        observable_id=42,
        ip_address="203.0.113.10",
    )

    assert result["observable_id"] == 42
    assert result["provider"] == "abuseipdb"
    assert result["status"] == "enriched"
    assert result["data"]["score"] == 75
    assert result["data"]["total_reports"] == 12
    assert result["error"] is None

    session.get.assert_called_once()


def test_check_ip_returns_quota_reached_on_429():
    session = Mock()
    response = Mock()
    response.status_code = 429
    session.get.return_value = response

    client = AbuseIPDBClient(
        api_key="test-key",
        session=session,
    )

    result = client.check_ip(
        observable_id=42,
        ip_address="203.0.113.10",
    )

    assert result["status"] == "quota_reached"
    assert result["error"] == "quota_reached"


def test_check_ip_returns_error_when_api_key_is_missing():
    client = AbuseIPDBClient(api_key=None)

    result = client.check_ip(
        observable_id=42,
        ip_address="203.0.113.10",
    )

    assert result["status"] == "error"
    assert result["error"] == "missing_api_key"


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__]))