import requests

from .results import build_result, utc_now


API_URL = "https://api.abuseipdb.com/api/v2/check"
PROVIDER = "abuseipdb"

# code HTTP -> (status, error)
HTTP_ERRORS = {
    429: ("quota_reached", "quota_reached"),
    401: ("error", "invalid_api_key"),
    403: ("error", "invalid_api_key"),
    400: ("error", "invalid_ip_address"),
    422: ("error", "invalid_ip_address"),
}


def build_abuseipdb_data(data: dict) -> dict:
    """Génère le dictionnaire normalisé à partir de la réponse AbuseIPDB."""
    return {
        "score": data.get("abuseConfidenceScore", 0),
        "total_reports": data.get("totalReports", 0),
        "country_code": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "domain": data.get("domain"),
        "last_reported_at": data.get("lastReportedAt"),
    }


class AbuseIPDBClient:
    def __init__(
        self,
        api_key: str | None,
        timeout: float = 15,
        session: requests.Session | None = None,
    ):
        # La clé est reçue une seule fois, au démarrage, puis gardée dans la session.
        self.api_key = api_key
        self.timeout = timeout
        self.session = session or requests.Session()

        if api_key:
            self.session.headers.update({
                "Accept": "application/json",
                "Key": api_key,
            })

    def check_ip(
        self,
        observable_id: int,
        ip_address: str,
        max_age_days: int = 90,
    ) -> dict:
        """Vérifie la réputation d'une adresse IP avec AbuseIPDB."""
        requested_at = utc_now()

        if not self.api_key:
            return build_result(PROVIDER, observable_id, "error", requested_at, error="missing_api_key")

        try:
            response = self.session.get(
                API_URL,
                params={"ipAddress": ip_address, "maxAgeInDays": max_age_days},
                timeout=self.timeout,
            )

            if response.status_code in HTTP_ERRORS:
                status, error = HTTP_ERRORS[response.status_code]
                return build_result(PROVIDER, observable_id, status, requested_at, error=error)

            response.raise_for_status()
            data = response.json().get("data")

        except requests.Timeout:
            return build_result(PROVIDER, observable_id, "error", requested_at, error="timeout")

        except (requests.RequestException, AttributeError, ValueError):
            return build_result(PROVIDER, observable_id, "error", requested_at, error="request_failed")

        if not isinstance(data, dict):
            return build_result(PROVIDER, observable_id, "error", requested_at, error="invalid_response")

        return build_result(PROVIDER, observable_id, "enriched", requested_at, data=build_abuseipdb_data(data))
