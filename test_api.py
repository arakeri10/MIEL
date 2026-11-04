from miel.common.config import load_settings
from miel.enrichment.providers import (
    AbuseIPDBClient,
    VirusTotalClient,
)


def main() -> None:
    settings = load_settings()

    abuseipdb = AbuseIPDBClient(
        api_key=settings.abuseipdb_api_key,
        timeout=settings.enrichment_timeout,
    )

    virustotal = VirusTotalClient(
        api_key=settings.vt_api_key,
        timeout=settings.enrichment_timeout,
    )

    ip_address = "8.8.8.8"
    observable_id = 1

    print("ABUSEIPDB")
    print(abuseipdb.check_ip(observable_id, ip_address))

    print("\nVIRUSTOTAL")
    print(virustotal.check_ip(observable_id, ip_address))


if __name__ == "__main__":
    main()