import json
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, Mock, patch

import psycopg
import pytest
import requests

from app.enrichment.API.abuseipdb import AbuseIPDBClient
from app.enrichment.API.virustotal import VirusTotalClient
from app.enrichment.enrichment import (
    EnrichmentService,
    InMemoryEnrichmentCache,
    PostgresEnrichmentCache,
    RateLimiter,
    enrich_observable,
    enrich_records,
    initialize_clients,
    initialize_service,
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
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")
    monkeypatch.setenv("ENRICHMENT_TIMEOUT_SECONDS", "15")

    with (
    patch("app.enrichment.enrichment.load_dotenv") as load_env,
    patch("app.enrichment.enrichment.AbuseIPDBClient") as abuse_class,
    patch("app.enrichment.enrichment.VirusTotalClient") as vt_class,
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


def test_initialize_service_uses_postgres_cache_when_connection_given():
    conn = MagicMock()
    with patch.dict("os.environ", {"ENRICHMENT_CACHE_TTL_SECONDS": "120"}):
        service = initialize_service(conn)

    assert isinstance(service.cache, PostgresEnrichmentCache)
    assert service.cache.conn is conn
    assert service.cache.ttl_seconds == 120


def test_postgres_cache_returns_fresh_row_as_cache_hit_and_applies_ttl():
    conn = MagicMock()
    fetched = datetime(2026, 11, 22, 10, 0, tzinfo=UTC)
    conn.execute.return_value.fetchone.return_value = ("enriched", {"score": 90}, fetched, fetched)
    cache = PostgresEnrichmentCache(conn, ttl_seconds=3600)

    result = cache.get(("abuseipdb", "ip", "203.0.113.10"))

    assert result == {
        "observable_id": "ip:203.0.113.10",
        "provider": "abuseipdb",
        "status": "enriched",
        "requested_at": "2026-11-22T10:00:00Z",
        "completed_at": "2026-11-22T10:00:00Z",
        "data": {"score": 90},
        "error": None,
        "cache_hit": True,
    }
    sql, params = conn.execute.call_args.args
    assert "fetched_at > now() - make_interval(secs => %s)" in sql
    assert params == ("abuseipdb", "ip", "203.0.113.10", 3600)


def test_postgres_cache_miss_returns_none():
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = None

    assert PostgresEnrichmentCache(conn).get(("virustotal", "url", "http://x.test/")) is None


def test_postgres_cache_upserts_only_enriched_and_not_found():
    conn = MagicMock()
    cache = PostgresEnrichmentCache(conn)
    key = ("virustotal", "sha256", "a" * 64)

    cache.put(key, {"status": "error", "requested_at": "2026-11-22T10:00:00Z"})
    cache.put(key, {"status": "quota_reached", "requested_at": "2026-11-22T10:00:00Z"})
    conn.execute.assert_not_called()

    cache.put(key, {"status": "not_found", "data": {}, "requested_at": "2026-11-22T10:00:00Z"})
    sql, params = conn.execute.call_args.args
    assert "ON CONFLICT (provider, type, normalized_value) DO UPDATE" in sql
    assert params[:4] == (*key, "not_found")


def test_postgres_cache_down_does_not_crash_pipeline():
    conn = MagicMock()
    conn.execute.side_effect = psycopg.OperationalError("connection lost")
    cache = PostgresEnrichmentCache(conn)
    key = ("virustotal", "ip", "203.0.113.10")

    assert cache.get(key) is None
    cache.put(key, {"status": "enriched", "data": {}, "requested_at": "2026-11-22T10:00:00Z"})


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


# ----- Client AbuseIPDB -----

def test_abuseipdb_check_ip_returns_normalized_data():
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


def test_abuseipdb_check_ip_returns_quota_reached_on_429():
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


def test_abuseipdb_check_ip_returns_error_when_api_key_is_missing():
    client = AbuseIPDBClient(api_key=None)

    result = client.check_ip(
        observable_id=42,
        ip_address="203.0.113.10",
    )

    assert result["status"] == "error"
    assert result["error"] == "missing_api_key"


# ----- Client VirusTotal -----

def test_virustotal_check_ip_returns_normalized_data():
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


def test_virustotal_check_ip_returns_quota_reached_on_429():
    session = Mock()
    response = Mock()
    response.status_code = 429
    session.get.return_value = response

    client = VirusTotalClient(api_key="test-key", session=session)
    result = client.check_ip(42, "203.0.113.10")

    assert result["status"] == "quota_reached"
    assert result["error"] == "quota_reached"


def test_virustotal_check_ip_returns_error_when_api_key_is_missing():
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


# ----- Contrat des clients CTI AbuseIPDB et VirusTotal -----
# Ce que chaque fonction reçoit et ce qu'elle renvoie. Aucun appel réseau :
# la session requests est simulée avec Mock.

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



if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))
