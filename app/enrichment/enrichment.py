"""Enrichissement des observables via AbuseIPDB et VirusTotal (cache, quotas, retries)."""

import logging
import os
from collections import defaultdict, deque
from copy import deepcopy
from datetime import UTC, datetime
from time import monotonic

import psycopg
from psycopg.types.json import Jsonb

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv() -> None:
        return None

from app.enrichment.API.abuseipdb import AbuseIPDBClient
from app.enrichment.API.virustotal import VirusTotalClient
from app.qualification.qualification import qualify_observable

LOGGER = logging.getLogger(__name__)


class InMemoryEnrichmentCache:
    def __init__(self, ttl_seconds: float = 24 * 60 * 60):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be greater than zero")
        self.ttl_seconds = ttl_seconds
        self._entries: dict[tuple[str, str, str], tuple[float, dict]] = {}

    def get(self, key: tuple[str, str, str]) -> dict | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        created_at, result = entry
        if monotonic() - created_at >= self.ttl_seconds:
            del self._entries[key]
            return None
        cached = deepcopy(result)
        cached["cache_hit"] = True
        return cached

    def put(self, key: tuple[str, str, str], result: dict) -> None:
        self._entries[key] = (monotonic(), deepcopy(result))


class PostgresEnrichmentCache:
    """Cache dans la table enrichments (postgres/migrations/002) : survit aux redémarrages."""

    def __init__(self, conn: psycopg.Connection, ttl_seconds: float = 24 * 60 * 60):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be greater than zero")
        self.conn = conn
        self.ttl_seconds = ttl_seconds

    def get(self, key: tuple[str, str, str]) -> dict | None:
        try:
            with self.conn.transaction():
                row = self.conn.execute(
                    "SELECT status, data, requested_at, fetched_at FROM enrichments"
                    " WHERE provider = %s AND type = %s AND normalized_value = %s"
                    " AND fetched_at > now() - make_interval(secs => %s)",
                    (*key, self.ttl_seconds),
                ).fetchone()
        except psycopg.Error as exc:
            # Base indisponible : on interroge l'API au lieu de bloquer le pipeline.
            LOGGER.warning("Cache CTI illisible (%s), appel API direct", exc)
            return None
        if row is None:
            return None
        provider, observable_type, value = key
        status, data, requested_at, fetched_at = row
        return {
            # Même identifiant stable que enrich_records().
            "observable_id": f"{observable_type}:{value}",
            "provider": provider,
            "status": status,
            "requested_at": _iso_utc(requested_at),
            "completed_at": _iso_utc(fetched_at),
            "data": data,
            "error": None,
            "cache_hit": True,
        }

    def put(self, key: tuple[str, str, str], result: dict) -> None:
        if result.get("status") not in {"enriched", "not_found"}:
            return
        try:
            with self.conn.transaction():
                self.conn.execute(
                    "INSERT INTO enrichments"
                    " (provider, type, normalized_value, status, data, requested_at, fetched_at)"
                    " VALUES (%s, %s, %s, %s, %s, %s, now())"
                    " ON CONFLICT (provider, type, normalized_value) DO UPDATE SET"
                    " status = EXCLUDED.status, data = EXCLUDED.data,"
                    " requested_at = EXCLUDED.requested_at, fetched_at = now()",
                    (*key, result["status"], Jsonb(result.get("data") or {}), result["requested_at"]),
                )
        except psycopg.Error as exc:
            LOGGER.warning("Cache CTI non enregistré (%s)", exc)


def _iso_utc(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


class RateLimiter:
    def __init__(self, limits: dict[str, tuple[int, float]] | None = None):
        self.limits = limits or {}
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, provider: str) -> bool:
        limit = self.limits.get(provider)
        if limit is None:
            return True
        maximum, period = limit
        now = monotonic()
        requests = self._requests[provider]
        while requests and now - requests[0] >= period:
            requests.popleft()
        if len(requests) >= maximum:
            return False
        requests.append(now)
        return True


class EnrichmentService:
    def __init__(
        self,
        abuseipdb,
        virustotal,
        cache: InMemoryEnrichmentCache | PostgresEnrichmentCache | None = None,
        rate_limiter: RateLimiter | None = None,
        retries: int = 0,
    ):
        if retries < 0:
            raise ValueError("retries must not be negative")
        self.abuseipdb = abuseipdb
        self.virustotal = virustotal
        self.cache = cache or InMemoryEnrichmentCache()
        self.rate_limiter = rate_limiter or RateLimiter()
        self.retries = retries

    @staticmethod
    def _providers(observable_type: str) -> list[str]:
        if observable_type == "ip":
            return ["abuseipdb", "virustotal"]
        if observable_type in {"url", "sha256"}:
            return ["virustotal"]
        raise ValueError(f"Unsupported observable type: {observable_type}")

    def _call_provider(self, provider: str, observable: dict) -> dict:
        method = {
            ("abuseipdb", "ip"): self.abuseipdb.check_ip,
            ("virustotal", "ip"): self.virustotal.check_ip,
            ("virustotal", "url"): self.virustotal.check_url,
            ("virustotal", "sha256"): self.virustotal.check_sha256,
        }[(provider, observable["type"])]
        return method(observable["id"], observable["normalized_value"])

    def _enrich_provider(self, provider: str, observable: dict) -> dict:
        key = (provider, observable["type"], observable["normalized_value"])
        cached = self.cache.get(key)
        if cached is not None:
            return cached

        if not self.rate_limiter.allow(provider):
            return {
                "observable_id": observable["id"],
                "provider": provider,
                "status": "quota_reached",
                "data": {},
                "error": "rate_limit",
                "cache_hit": False,
            }

        result = self._call_provider(provider, observable)
        attempts = 0
        while result.get("status") == "error" and attempts < self.retries:
            attempts += 1
            result = self._call_provider(provider, observable)
        if result.get("status") in {"enriched", "not_found"}:
            self.cache.put(key, result)
        return result

    def enrich(self, observables: list[dict]) -> list[dict]:
        """Enrich higher-value observables first and return normalized provider results."""
        priority = {"sha256": 0, "url": 1, "ip": 2}
        ordered = sorted(observables, key=lambda item: priority[item["type"]])
        results = []
        for observable in ordered:
            for provider in self._providers(observable["type"]):
                results.append(self._enrich_provider(provider, observable))
        return results


def initialize_clients():
    load_dotenv()

    timeout = float(
        os.getenv("ENRICHMENT_TIMEOUT_SECONDS", "15")
    )

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero")

    abuseipdb = AbuseIPDBClient(
        api_key=os.getenv("ABUSEIPDB_API_KEY"),
        timeout=timeout,
    )

    virustotal = VirusTotalClient(
        api_key=os.getenv("VIRUSTOTAL_API_KEY"),
        timeout=timeout,
    )

    return abuseipdb, virustotal


def initialize_service(conn: psycopg.Connection | None = None) -> EnrichmentService:
    """Create the configured orchestration service from environment variables.

    Avec une connexion PostgreSQL (app/database/connection.py), le cache est stocké
    dans la table enrichments ; sans connexion (tests, local), il reste en mémoire.
    """
    abuseipdb, virustotal = initialize_clients()
    cache_ttl = float(os.getenv("ENRICHMENT_CACHE_TTL_SECONDS", "86400"))
    retries = int(os.getenv("ENRICHMENT_RETRIES", "1"))
    vt_per_minute = int(os.getenv("VIRUSTOTAL_REQUESTS_PER_MINUTE", "4"))
    abuse_per_day = int(os.getenv("ABUSEIPDB_REQUESTS_PER_DAY", "1000"))
    return EnrichmentService(
        abuseipdb=abuseipdb,
        virustotal=virustotal,
        cache=(
            PostgresEnrichmentCache(conn, cache_ttl) if conn is not None
            else InMemoryEnrichmentCache(cache_ttl)
        ),
        rate_limiter=RateLimiter({
            "virustotal": (vt_per_minute, 60),
            "abuseipdb": (abuse_per_day, 24 * 60 * 60),
        }),
        retries=retries,
    )

def enrich_records(records: list[dict], service: EnrichmentService) -> list[dict]:
    """Fill each extracted record's enrichments and qualifications in place."""
    for record in records:
        observables = record["observables"]
        for observable in observables:
            # Stable id (not a counter): cached results keep the id of the first lookup.
            observable["id"] = f'{observable["type"]}:{observable["normalized_value"]}'
        results = service.enrich(observables)
        record["enrichments"] = results
        record["qualifications"] = [
            qualify_observable(
                observable,
                [r for r in results if r.get("observable_id") == observable["id"]],
            )
            for observable in observables
        ]
    return records


def enrich_observable(
    observable_id: int,
    observable_type: str,
    value: str,
    abuseipdb: AbuseIPDBClient,
    virustotal: VirusTotalClient,
) -> list[dict]:
    results = []

    if observable_type == "ip":
        results.append(
            abuseipdb.check_ip(observable_id, value)
        )
        results.append(
            virustotal.check_ip(observable_id, value)
        )

    elif observable_type == "url":
        results.append(
            virustotal.check_url(observable_id, value)
        )

    elif observable_type == "sha256":
        results.append(
            virustotal.check_sha256(observable_id, value)
        )

    else:
        raise ValueError(
            f"Unsupported observable type: {observable_type}"
        )

    return results
