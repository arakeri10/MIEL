import os

from dotenv import load_dotenv

from miel.enrichment.providers import (
    AbuseIPDBClient,
    VirusTotalClient,
)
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