"""Test d'intégration optionnel : appelle les vraies API AbuseIPDB et VirusTotal.

Il ne tourne que si les clés sont définies dans l'environnement, sinon il est ignoré.
3 requêtes au total : AbuseIPDB 8.8.8.8, VirusTotal 8.8.8.8 et le SHA-256 EICAR.
Les clés ne sont jamais affichées.
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.enrichment.providers import AbuseIPDBClient, VirusTotalClient

IP = "8.8.8.8"
# SHA-256 du fichier de test antivirus EICAR (inoffensif, connu de VirusTotal)
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")
# Même règle que initialize_clients() : VT_API_KEY est aussi accepté
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("VT_API_KEY")

pytestmark = pytest.mark.skipif(
    not (ABUSEIPDB_KEY and VIRUSTOTAL_KEY),
    reason="ABUSEIPDB_API_KEY et VIRUSTOTAL_API_KEY (ou VT_API_KEY) non définies",
)

RESULT_KEYS = {
    "observable_id", "provider", "status", "requested_at",
    "completed_at", "data", "error", "cache_hit",
}
ABUSEIPDB_FIELDS = {
    "score", "total_reports", "country_code", "isp",
    "usage_type", "domain", "last_reported_at",
}
VIRUSTOTAL_FIELDS = {
    "malicious", "suspicious", "harmless", "undetected",
    "reputation", "last_analysis_date",
}


def assert_enriched(result: dict, fields: set) -> None:
    # Le message d'échec montre le code d'erreur, jamais la clé.
    assert result["status"] == "enriched", result["error"]
    assert set(result) == RESULT_KEYS
    assert set(result["data"]) == fields


def test_abuseipdb_check_ip_live():
    result = AbuseIPDBClient(api_key=ABUSEIPDB_KEY).check_ip(1, IP)

    assert_enriched(result, ABUSEIPDB_FIELDS)


def test_virustotal_check_ip_live():
    result = VirusTotalClient(api_key=VIRUSTOTAL_KEY).check_ip(1, IP)

    assert_enriched(result, VIRUSTOTAL_FIELDS)


def test_virustotal_check_sha256_live():
    result = VirusTotalClient(api_key=VIRUSTOTAL_KEY).check_sha256(2, EICAR_SHA256)

    assert_enriched(result, VIRUSTOTAL_FIELDS)
