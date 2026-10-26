import os


import requests
from dotenv import load_dotenv

load_dotenv()


API_URL = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = (5, 15)


def check_ip(ip_address: str, max_age_days: int = 90) -> dict:
    """
    Interroge AbuseIPDB pour obtenir la réputation d'une adresse IP.
    """

    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        return {
            "provider": "abuseipdb",
            "observable_type": "ip",
            "observable": ip_address,
            "state": "pending",
            "error": "missing_api_key",
        }

    headers = {
        "Accept": "application/json",
        "Key": api_key,
    }

    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": max_age_days,
    }

    try:
        response = requests.get(
            API_URL,
            headers=headers,
            params=params,
            timeout=TIMEOUT,
        )

        if response.status_code == 429:
            return {
                "provider": "abuseipdb",
                "observable_type": "ip",
                "observable": ip_address,
                "state": "quota_reached",
            }

        if response.status_code in (401, 403):
            return {
                "provider": "abuseipdb",
                "observable_type": "ip",
                "observable": ip_address,
                "state": "error",
                "error": "invalid_api_key",
            }

        if response.status_code in (400, 422):
            return {
                "provider": "abuseipdb",
                "observable_type": "ip",
                "observable": ip_address,
                "state": "error",
                "error": "invalid_ip_address",
            }

        response.raise_for_status()

        data = response.json()["data"]

        return {
            "provider": "abuseipdb",
            "observable_type": "ip",
            "observable": ip_address,
            "state": "enriched",
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
            "domain": data.get("domain"),
            "last_reported_at": data.get("lastReportedAt"),
        }

    except requests.Timeout:
        return {
            "provider": "abuseipdb",
            "observable_type": "ip",
            "observable": ip_address,
            "state": "pending",
            "error": "timeout",
        }

    except requests.RequestException as error:
        return {
            "provider": "abuseipdb",
            "observable_type": "ip",
            "observable": ip_address,
            "state": "pending",
            "error": str(error),
        }