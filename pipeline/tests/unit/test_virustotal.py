import sys
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.enrichment.providers.virustotal import VirusTotalClient

import pytest


def test_check_ip_returns_normalized_data():
    session = Mock()
    response = Mock()
    response.status_code = 200
    response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 3,
                    "suspicious": 1,
                    "harmless": 50,
                    "undetected": 20,
                },
                "reputation": 100,
                "last_analysis_date": 1793798015,
            }
        }
    }
    session.get.return_value = response

    client = VirusTotalClient(api_key="test-key", session=session)
    result = client.check_ip(42, "203.0.113.10")

    assert result["observable_id"] == 42
    assert result["provider"] == "virustotal"
    assert result["status"] == "enriched"
    assert result["data"]["malicious"] == 3
    assert result["data"]["suspicious"] == 1
    assert result["error"] is None
    session.get.assert_called_once()


def test_check_ip_returns_not_found_on_404():
    session = Mock()
    response = Mock()
    response.status_code = 404
    session.get.return_value = response

    client = VirusTotalClient(api_key="test-key", session=session)
    result = client.check_ip(42, "203.0.113.10")

    assert result["status"] == "not_found"


def test_check_ip_returns_quota_reached_on_429():
    session = Mock()
    response = Mock()
    response.status_code = 429
    session.get.return_value = response

    client = VirusTotalClient(api_key="test-key", session=session)
    result = client.check_ip(42, "203.0.113.10")

    assert result["status"] == "quota_reached"
    assert result["error"] == "quota_reached"


def test_check_ip_returns_error_when_api_key_is_missing():
    client = VirusTotalClient(api_key=None)

    result = client.check_ip(42, "203.0.113.10")

    assert result["status"] == "error"
    assert result["error"] == "missing_api_key"


def test_check_sha256_rejects_invalid_hash_without_calling_api():
    session = Mock()

    client = VirusTotalClient(api_key="test-key", session=session)
    result = client.check_sha256(42, "not-a-hash")

    assert result["error"] == "invalid_sha256"
    session.get.assert_not_called()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))