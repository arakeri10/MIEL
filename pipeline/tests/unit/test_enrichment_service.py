import pytest
from unittest.mock import Mock

from miel.enrichment.service import enrich_observable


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