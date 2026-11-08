"""Tests de contrat des clients CTI AbuseIPDB et VirusTotal.

Ils documentent ce que chaque fonction reçoit et ce qu'elle renvoie
(voir docs/contracts/enrichment-api.md). Aucun appel réseau : la session
requests est simulée avec Mock.
"""

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.enrichment.providers import AbuseIPDBClient, VirusTotalClient

API_KEY = "test-key"
TIMEOUT = 7
OBSERVABLE_ID = 42
IP = "203.0.113.10"
URL = "http://example.com/malware.sh"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# Fonctions publiques testées : nom -> (classe, méthode, valeur envoyée par défaut)
FUNCTIONS = {
    "abuseipdb.check_ip": (AbuseIPDBClient, "check_ip", IP),
    "virustotal.check_ip": (VirusTotalClient, "check_ip", IP),
    "virustotal.check_url": (VirusTotalClient, "check_url", URL),
    "virustotal.check_sha256": (VirusTotalClient, "check_sha256", SHA256),
}

RESULT_KEYS = {
    "observable_id", "provider", "status", "requested_at",
    "completed_at", "data", "error", "cache_hit",
}
STATUSES = {"enriched", "not_found", "quota_reached", "error"}

SUCCESS_PAYLOAD = {
    "abuseipdb": {
        "data": {
            "abuseConfidenceScore": 75,
            "totalReports": 12,
            "countryCode": "FR",
            "isp": "Example ISP",
            "usageType": "Data Center",
            "domain": "example.com",
            "lastReportedAt": "2026-11-04T10:00:00+00:00",
        }
    },
    "virustotal": {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 3,
                    "suspicious": 1,
                    "harmless": 50,
                    "undetected": 20,
                },
                "reputation": -12,
                "last_analysis_date": 1793798015,
            }
        }
    },
}

EXPECTED_DATA = {
    "abuseipdb": {
        "score": 75,
        "total_reports": 12,
        "country_code": "FR",
        "isp": "Example ISP",
        "usage_type": "Data Center",
        "domain": "example.com",
        "last_reported_at": "2026-11-04T10:00:00+00:00",
    },
    "virustotal": {
        "malicious": 3,
        "suspicious": 1,
        "harmless": 50,
        "undetected": 20,
        "reputation": -12,
        "last_analysis_date": 1793798015,
    },
}

EMPTY_PAYLOAD = {
    "abuseipdb": {"data": {}},
    "virustotal": {"data": {"attributes": {}}},
}

DEFAULT_DATA = {
    "abuseipdb": {
        "score": 0,
        "total_reports": 0,
        "country_code": None,
        "isp": None,
        "usage_type": None,
        "domain": None,
        "last_reported_at": None,
    },
    "virustotal": {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "reputation": None,
        "last_analysis_date": None,
    },
}


def provider_of(function: str) -> str:
    return function.split(".")[0]


def make_session(
    status_code: int = 200,
    payload: dict | None = None,
    body: bytes | None = None,
) -> Mock:
    """Session simulée qui renvoie une vraie requests.Response.

    Une vraie Response garde le comportement réel de raise_for_status() et json(),
    alors qu'un Mock ne lèverait jamais d'erreur.
    """
    response = requests.Response()
    response.status_code = status_code
    response._content = body if body is not None else json.dumps(payload or {}).encode()
    response.url = "https://api.example.test"

    session = Mock()
    session.headers = {}
    session.get.return_value = response
    return session


def call(
    function: str,
    session: Mock,
    api_key: str | None = API_KEY,
    value: str | None = None,
) -> dict:
    client_class, method, default_value = FUNCTIONS[function]
    client = client_class(api_key=api_key, timeout=TIMEOUT, session=session)
    return getattr(client, method)(OBSERVABLE_ID, default_value if value is None else value)


def assert_contract(result: dict, function: str) -> None:
    """Vérifie le format commun de sortie (contrat §4 et §5)."""
    assert set(result) == RESULT_KEYS
    assert result["observable_id"] == OBSERVABLE_ID
    assert result["provider"] == provider_of(function)
    assert result["status"] in STATUSES
    assert result["cache_hit"] is False
    assert isinstance(result["data"], dict)

    dates = []
    for field in ("requested_at", "completed_at"):
        assert result[field].endswith("Z")
        date = datetime.fromisoformat(result[field])
        assert date.utcoffset() == timedelta(0)
        dates.append(date)
    assert dates[0] <= dates[1]

    if result["status"] == "enriched":
        assert result["error"] is None
    else:
        assert result["data"] == {}


# --- 1. Format de sortie -----------------------------------------------------
# assert_contract est aussi appelé dans les tests d'erreur plus bas :
# le format est donc vérifié sur tous les chemins, pas seulement en cas de succès.

@pytest.mark.parametrize("function", FUNCTIONS)
def test_success_result_has_contract_format(function):
    provider = provider_of(function)
    result = call(function, make_session(200, SUCCESS_PAYLOAD[provider]))

    assert_contract(result, function)
    assert result["status"] == "enriched"


# --- 2. Données normalisées --------------------------------------------------

@pytest.mark.parametrize("function", FUNCTIONS)
def test_success_data_contains_exactly_normalized_fields(function):
    provider = provider_of(function)
    result = call(function, make_session(200, SUCCESS_PAYLOAD[provider]))

    assert result["data"] == EXPECTED_DATA[provider]


@pytest.mark.parametrize("function", FUNCTIONS)
def test_missing_fields_use_default_values(function):
    provider = provider_of(function)
    result = call(function, make_session(200, EMPTY_PAYLOAD[provider]))

    assert_contract(result, function)
    assert result["data"] == DEFAULT_DATA[provider]


# --- 3. Ce qui est envoyé à l'API --------------------------------------------

def test_abuseipdb_check_ip_sends_expected_request():
    session = make_session(200, SUCCESS_PAYLOAD["abuseipdb"])

    call("abuseipdb.check_ip", session)

    session.get.assert_called_once_with(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": IP, "maxAgeInDays": 90},
        timeout=TIMEOUT,
    )
    assert session.headers == {"Accept": "application/json", "Key": API_KEY}


def test_abuseipdb_check_ip_forwards_max_age_days():
    session = make_session(200, SUCCESS_PAYLOAD["abuseipdb"])
    client = AbuseIPDBClient(api_key=API_KEY, timeout=TIMEOUT, session=session)

    client.check_ip(OBSERVABLE_ID, IP, max_age_days=30)

    assert session.get.call_args.kwargs["params"]["maxAgeInDays"] == 30


@pytest.mark.parametrize(("function", "value", "expected_url"), [
    (
        "virustotal.check_ip",
        IP,
        f"https://www.virustotal.com/api/v3/ip_addresses/{IP}",
    ),
    (
        # En base64 standard cette URL donne "aHR0cDovL3Rlc3QuY29tL34+Pw==" :
        # on vérifie que "+" devient "-" (url-safe) et que les "=" sont retirés.
        "virustotal.check_url",
        "http://test.com/~>?",
        "https://www.virustotal.com/api/v3/urls/aHR0cDovL3Rlc3QuY29tL34-Pw",
    ),
    (
        "virustotal.check_sha256",
        SHA256,
        f"https://www.virustotal.com/api/v3/files/{SHA256}",
    ),
    (
        "virustotal.check_sha256",
        SHA256.upper(),
        f"https://www.virustotal.com/api/v3/files/{SHA256.upper()}",
    ),
])
def test_virustotal_sends_expected_request(function, value, expected_url):
    session = make_session(200, SUCCESS_PAYLOAD["virustotal"])

    call(function, session, value=value)

    session.get.assert_called_once_with(expected_url, timeout=TIMEOUT)
    assert session.headers == {"Accept": "application/json", "x-apikey": API_KEY}


# --- 4. Codes HTTP -----------------------------------------------------------

# code HTTP -> (status, error) attendus
HTTP_MAPPING = {
    "abuseipdb": [
        (200, "enriched", None),
        (400, "error", "invalid_ip_address"),
        (401, "error", "invalid_api_key"),
        (403, "error", "invalid_api_key"),
        (404, "error", "request_failed"),
        (422, "error", "invalid_ip_address"),
        (429, "quota_reached", "quota_reached"),
        (500, "error", "request_failed"),
        (503, "error", "request_failed"),
    ],
    "virustotal": [
        (200, "enriched", None),
        (400, "error", "invalid_request"),
        (401, "error", "invalid_api_key"),
        (403, "error", "invalid_api_key"),
        (404, "not_found", None),
        (422, "error", "request_failed"),
        (429, "quota_reached", "quota_reached"),
        (500, "error", "request_failed"),
        (503, "error", "request_failed"),
    ],
}

HTTP_CASES = [
    (function, *case)
    for function in FUNCTIONS
    for case in HTTP_MAPPING[provider_of(function)]
]


@pytest.mark.parametrize(("function", "status_code", "status", "error"), HTTP_CASES)
def test_http_status_code_mapping(function, status_code, status, error):
    # Le corps est valide : seul le code HTTP doit décider du résultat.
    provider = provider_of(function)
    result = call(function, make_session(status_code, SUCCESS_PAYLOAD[provider]))

    assert_contract(result, function)
    assert (result["status"], result["error"]) == (status, error)


# --- 5. Pannes ---------------------------------------------------------------

@pytest.mark.parametrize("function", FUNCTIONS)
@pytest.mark.parametrize(("exception", "error"), [
    (requests.Timeout, "timeout"),
    (requests.ConnectionError, "request_failed"),  # couvre aussi l'erreur DNS
])
def test_network_failure_returns_error(function, exception, error):
    session = make_session()
    session.get.side_effect = exception("panne simulée")

    result = call(function, session)

    assert_contract(result, function)
    assert (result["status"], result["error"]) == ("error", error)


INVALID_RESPONSES = {
    "abuseipdb": [
        (b"<html>pas du JSON</html>", "request_failed"),
        (b"{}", "invalid_response"),
        (b'{"data": null}', "invalid_response"),
        (b'{"data": []}', "invalid_response"),
    ],
    "virustotal": [
        (b"<html>pas du JSON</html>", "request_failed"),
        (b"{}", "request_failed"),
        (b'{"data": {}}', "request_failed"),
        (b"[]", "request_failed"),
    ],
}

INVALID_CASES = [
    (function, *case)
    for function in FUNCTIONS
    for case in INVALID_RESPONSES[provider_of(function)]
]


@pytest.mark.parametrize(("function", "body", "error"), INVALID_CASES)
def test_invalid_response_returns_error(function, body, error):
    result = call(function, make_session(200, body=body))

    assert_contract(result, function)
    assert (result["status"], result["error"]) == ("error", error)


@pytest.mark.xfail(
    raises=AttributeError,
    strict=True,
    reason="Écart au contrat §8 : ce JSON fait planter le client au lieu de renvoyer status=error",
)
@pytest.mark.parametrize(("function", "body"), [
    ("abuseipdb.check_ip", b"[]"),
    ("virustotal.check_ip", b'{"data": {"attributes": null}}'),
    ("virustotal.check_ip", b'{"data": {"attributes": {"last_analysis_stats": null}}}'),
])
def test_unexpected_json_shape_returns_error(function, body):
    result = call(function, make_session(200, body=body))

    assert result["status"] == "error"


@pytest.mark.parametrize("function", FUNCTIONS)
@pytest.mark.parametrize("api_key", [None, ""])
def test_missing_api_key_returns_error_without_network(function, api_key):
    session = make_session()

    result = call(function, session, api_key=api_key)

    assert_contract(result, function)
    assert (result["status"], result["error"]) == ("error", "missing_api_key")
    session.get.assert_not_called()


@pytest.mark.parametrize("value", [
    "",
    "abc",
    "a" * 63,
    "a" * 65,
    "g" * 64,
    " " + SHA256,
    SHA256 + "\n",
])
def test_invalid_sha256_returns_error_without_network(value):
    session = make_session()

    result = call("virustotal.check_sha256", session, value=value)

    assert_contract(result, "virustotal.check_sha256")
    assert (result["status"], result["error"]) == ("error", "invalid_sha256")
    session.get.assert_not_called()
