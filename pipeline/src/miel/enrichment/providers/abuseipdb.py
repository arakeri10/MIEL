from datetime import datetime, timezone

import requests


API_URL = "https://api.abuseipdb.com/api/v2/check"


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


class AbuseIPDBClient:
    def __init__(
        self,
        api_key: str | None,
        timeout: float = 15,
        session: requests.Session | None = None,
    ):
        self.api_key = api_key
        self.timeout = timeout
        self.session = session or requests.Session()

        if api_key:
            self.session.headers.update({
                "Accept": "application/json",
                "Key": api_key,
            })

    def _result(
        self,
        observable_id: int,
        status: str,
        requested_at: str,
        data: dict | None = None,
        error: str | None = None,
    ) -> dict:
        return {
            "observable_id": observable_id,
            "provider": "abuseipdb",
            "status": status,
            "requested_at": requested_at,
            "completed_at": _utc_now(),
            "data": data or {},
            "error": error,
            "cache_hit": False,
        }

    def check_ip(
        self,
        observable_id: int,
        ip_address: str,
        max_age_days: int = 90,
    ) -> dict:
        """
        Checks the reputation of an IP address with AbuseIPDB.
        """

        requested_at = _utc_now()

        if not self.api_key:
            return self._result(
                observable_id=observable_id,
                status="error",
                requested_at=requested_at,
                error="missing_api_key",
            )

        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_days,
        }

        try:
            response = self.session.get(
                API_URL,
                params=params,
                timeout=self.timeout,
            )

            if response.status_code == 429:
                return self._result(
                    observable_id,
                    "quota_reached",
                    requested_at,
                    error="quota_reached",
                )

            if response.status_code in (401, 403):
                return self._result(
                    observable_id,
                    "error",
                    requested_at,
                    error="invalid_api_key",
                )

            if response.status_code in (400, 422):
                return self._result(
                    observable_id,
                    "error",
                    requested_at,
                    error="invalid_ip_address",
                )

            response.raise_for_status()

            payload = response.json()
            data = payload.get("data")

            if not isinstance(data, dict):
                return self._result(
                    observable_id,
                    "error",
                    requested_at,
                    error="invalid_response",
                )

            return self._result(
                observable_id=observable_id,
                status="enriched",
                requested_at=requested_at,
                data={
                    "score": data.get(
                        "abuseConfidenceScore", 0
                    ),
                    "total_reports": data.get(
                        "totalReports", 0
                    ),
                    "country_code": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "usage_type": data.get("usageType"),
                    "domain": data.get("domain"),
                    "last_reported_at": data.get(
                        "lastReportedAt"
                    ),
                },
            )

        except requests.Timeout:
            return self._result(
                observable_id,
                "error",
                requested_at,
                error="timeout",
            )

        except (requests.RequestException, ValueError):
            return self._result(
                observable_id,
                "error",
                requested_at,
                error="request_failed",
            )