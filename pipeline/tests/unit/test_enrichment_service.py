import sys
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest

from enrichment import (
    enrich_observable,
    initialize_clients,
)


def test_ip_is_sent_to_both_providers():
    abuseipdb = Mock()
    virustotal = Mock()

    abuse_result = {"provider": "abuseipdb", "status": "enriched"}
    vt_result = {"provider": "virustotal", "status": "enriched"}

    abuseipdb.check_ip.return_value = abuse_result
    virustotal.check_ip.return_value = vt_result

    results = enrich_observable(
        observable_id=1,
        observable_type="ip",
        value="203.0.113.10",
        abuseipdb=abuseipdb,
        virustotal=virustotal,
    )

    assert results == [abuse_result, vt_result]
    abuseipdb.check_ip.assert_called_once_with(1, "203.0.113.10")
    virustotal.check_ip.assert_called_once_with(1, "203.0.113.10")


def test_url_is_sent_to_virustotal():
    abuseipdb = Mock()
    virustotal = Mock()
    vt_result = {"provider": "virustotal", "status": "enriched"}
    virustotal.check_url.return_value = vt_result

    results = enrich_observable(
        observable_id=2,
        observable_type="url",
        value="https://example.com",
        abuseipdb=abuseipdb,
        virustotal=virustotal,
    )

    assert results == [vt_result]
    virustotal.check_url.assert_called_once_with(
        2, "https://example.com"
    )
    abuseipdb.check_ip.assert_not_called()


def test_sha256_is_sent_to_virustotal():
    abuseipdb = Mock()
    virustotal = Mock()
    vt_result = {"provider": "virustotal", "status": "enriched"}
    virustotal.check_sha256.return_value = vt_result
    sha256 = "a" * 64

    results = enrich_observable(
        observable_id=3,
        observable_type="sha256",
        value=sha256,
        abuseipdb=abuseipdb,
        virustotal=virustotal,
    )

    assert results == [vt_result]
    virustotal.check_sha256.assert_called_once_with(3, sha256)


def test_unsupported_type_raises_value_error():
    with pytest.raises(ValueError, match="Unsupported observable type"):
        enrich_observable(
            observable_id=4,
            observable_type="domain",
            value="example.com",
            abuseipdb=Mock(),
            virustotal=Mock(),
        )

def test_clients_initialized_once_and_reused(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    monkeypatch.setenv("VT_API_KEY", "test-vt-key")
    monkeypatch.setenv("ENRICHMENT_TIMEOUT_SECONDS", "15")

    with (
    patch("enrichment.load_dotenv") as load_env,
    patch("enrichment.AbuseIPDBClient") as abuse_class,
    patch("enrichment.VirusTotalClient") as vt_class,
    ):
        abuseipdb, virustotal = initialize_clients()

        enrich_observable(
            1, "ip", "203.0.113.10", abuseipdb, virustotal
        )

        enrich_observable(
            2, "ip", "203.0.113.20", abuseipdb, virustotal
        )

        load_env.assert_called_once()

        abuse_class.assert_called_once_with(
            api_key="test-abuse-key",
            timeout=15.0,
        )

        vt_class.assert_called_once_with(
            api_key="test-vt-key",
            timeout=15.0,
        )

        assert abuseipdb.check_ip.call_count == 2
        assert virustotal.check_ip.call_count == 2


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))