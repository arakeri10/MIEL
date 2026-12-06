import os

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv() -> None:
        return None

from miel.enrichment.providers import AbuseIPDBClient, VirusTotalClient
from miel.enrichment import (
    EnrichmentService,
    InMemoryEnrichmentCache,
    RateLimiter,
)
from miel.qualification import qualify_observable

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
        api_key=os.getenv("VT_API_KEY")
        or os.getenv("VIRUSTOTAL_API_KEY"),
        timeout=timeout,
    )

    return abuseipdb, virustotal


def initialize_service() -> EnrichmentService:
    """Create the configured orchestration service from environment variables."""
    abuseipdb, virustotal = initialize_clients()
    cache_ttl = float(os.getenv("ENRICHMENT_CACHE_TTL_SECONDS", "86400"))
    retries = int(os.getenv("ENRICHMENT_RETRIES", "1"))
    vt_per_minute = int(os.getenv("VIRUSTOTAL_REQUESTS_PER_MINUTE", "4"))
    abuse_per_day = int(os.getenv("ABUSEIPDB_REQUESTS_PER_DAY", "1000"))
    return EnrichmentService(
        abuseipdb=abuseipdb,
        virustotal=virustotal,
        cache=InMemoryEnrichmentCache(cache_ttl),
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