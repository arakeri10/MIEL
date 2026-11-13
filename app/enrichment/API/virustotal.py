import base64
import re

import requests

from .results import build_result, utc_now


API_URL = "https://www.virustotal.com/api/v3"
PROVIDER = "virustotal"

# code HTTP -> (status, error)
HTTP_ERRORS = {
    404: ("not_found", None),
    429: ("quota_reached", "quota_reached"),
    401: ("error", "invalid_api_key"),
    403: ("error", "invalid_api_key"),
    400: ("error", "invalid_request"),
}


def _encode_url(url: str) -> str:
    """Convertit une URL en identifiant compatible avec l'API VirusTotal."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def build_virustotal_data(attributes: dict) -> dict:
    """Génère le dictionnaire normalisé à partir des attributs VirusTotal."""
    stats = attributes.get("last_analysis_stats", {})

    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attributes.get("reputation"),
        "last_analysis_date": attributes.get("last_analysis_date"),
    }


class VirusTotalClient:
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
                "x-apikey": api_key,
            })

    def _get(self, observable_id: int, endpoint: str) -> dict:
        requested_at = utc_now()

        if not self.api_key:
            return build_result(PROVIDER, observable_id, "error", requested_at, error="missing_api_key")

        try:
            response = self.session.get(f"{API_URL}{endpoint}", timeout=self.timeout)

            if response.status_code in HTTP_ERRORS:
                status, error = HTTP_ERRORS[response.status_code]
                return build_result(PROVIDER, observable_id, status, requested_at, error=error)

            response.raise_for_status()
            data = build_virustotal_data(response.json()["data"]["attributes"])

        except requests.Timeout:
            return build_result(PROVIDER, observable_id, "error", requested_at, error="timeout")

        except (requests.RequestException, AttributeError, KeyError, TypeError, ValueError):
            return build_result(PROVIDER, observable_id, "error", requested_at, error="request_failed")

        return build_result(PROVIDER, observable_id, "enriched", requested_at, data=data)

    def check_ip(self, observable_id: int, ip_address: str) -> dict:
        return self._get(observable_id, f"/ip_addresses/{ip_address}")

    def check_url(self, observable_id: int, url: str) -> dict:
        return self._get(observable_id, f"/urls/{_encode_url(url)}")

    def check_sha256(self, observable_id: int, sha256: str) -> dict:
        if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
            return build_result(PROVIDER, observable_id, "error", utc_now(), error="invalid_sha256")

        return self._get(observable_id, f"/files/{sha256}")
