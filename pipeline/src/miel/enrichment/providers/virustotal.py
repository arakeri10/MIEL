import base64
import re
from datetime import datetime, timezone

import requests


API_URL = "https://www.virustotal.com/api/v3"


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _encode_url(url: str) -> str:
    """
    Converts a URL into an identifier compatible with
    the VirusTotal API.
    """

    encoded_url = base64.urlsafe_b64encode(
        url.encode()
    ).decode()

    return encoded_url.rstrip("=")


class VirusTotalClient:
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
                "x-apikey": api_key,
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
            "provider": "virustotal",
            "status": status,
            "requested_at": requested_at,
            "completed_at": _utc_now(),
            "data": data or {},
            "error": error,
            "cache_hit": False,
        }

    def _check_observable(
        self,
        observable_id: int,
        observable_type: str,
        value: str,
    ) -> dict:
        requested_at = _utc_now()

        if not self.api_key:
            return self._result(
                observable_id,
                "error",
                requested_at,
                error="missing_api_key",
            )

        if observable_type == "ip":
            endpoint = f"/ip_addresses/{value}"

        elif observable_type == "url":
            endpoint = f"/urls/{_encode_url(value)}"

        elif observable_type == "sha256":
            if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
                return self._result(
                    observable_id,
                    "error",
                    requested_at,
                    error="invalid_sha256",
                )

            endpoint = f"/files/{value}"

        else:
            return self._result(
                observable_id,
                "error",
                requested_at,
                error="unsupported_observable_type",
            )

        try:
            response = self.session.get(
                f"{API_URL}{endpoint}",
                timeout=self.timeout,
            )

            if response.status_code == 404:
                return self._result(
                    observable_id,
                    "not_found",
                    requested_at,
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

            if response.status_code == 400:
                return self._result(
                    observable_id,
                    "error",
                    requested_at,
                    error="invalid_request",
                )

            response.raise_for_status()

            payload = response.json()
            attributes = payload["data"]["attributes"]
            stats = attributes.get(
                "last_analysis_stats", {}
            )

            return self._result(
                observable_id=observable_id,
                status="enriched",
                requested_at=requested_at,
                data={
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": attributes.get("reputation"),
                    "last_analysis_date": attributes.get(
                        "last_analysis_date"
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

        except (
            requests.RequestException,
            KeyError,
            TypeError,
            ValueError,
        ):
            return self._result(
                observable_id,
                "error",
                requested_at,
                error="request_failed",
            )

    def check_ip(
        self,
        observable_id: int,
        ip_address: str,
    ) -> dict:
        return self._check_observable(
            observable_id,
            "ip",
            ip_address,
        )

    def check_url(
        self,
        observable_id: int,
        url: str,
    ) -> dict:
        return self._check_observable(
            observable_id,
            "url",
            url,
        )

    def check_sha256(
        self,
        observable_id: int,
        sha256: str,
    ) -> dict:
        return self._check_observable(
            observable_id,
            "sha256",
            sha256,
        )