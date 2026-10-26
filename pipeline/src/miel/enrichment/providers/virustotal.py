import base64
import os
import re

import requests
from dotenv import load_dotenv


load_dotenv()

API_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = (5, 15)


def _encode_url(url: str) -> str:
    """
    Convertit une URL en identifiant accepté par VirusTotal.
    """

    encoded_url = base64.urlsafe_b64encode(url.encode()).decode()
    return encoded_url.rstrip("=")


def _check_observable(observable_type: str, value: str) -> dict:
    """
    Fonction interne utilisée pour interroger VirusTotal.
    """

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        return {
            "provider": "virustotal",
            "observable_type": observable_type,
            "observable": value,
            "state": "pending",
            "error": "missing_api_key",
        }

    if observable_type == "ip":
        endpoint = f"/ip_addresses/{value}"

    elif observable_type == "url":
        url_id = _encode_url(value)
        endpoint = f"/urls/{url_id}"

    elif observable_type == "sha256":
        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            return {
                "provider": "virustotal",
                "observable_type": "sha256",
                "observable": value,
                "state": "error",
                "error": "invalid_sha256",
            }

        endpoint = f"/files/{value}"

    else:
        return {
            "provider": "virustotal",
            "observable_type": observable_type,
            "observable": value,
            "state": "error",
            "error": "unsupported_observable_type",
        }

    headers = {
        "Accept": "application/json",
        "x-apikey": api_key,
    }

    try:
        response = requests.get(
            f"{API_URL}{endpoint}",
            headers=headers,
            timeout=TIMEOUT,
        )

        if response.status_code == 404:
            return {
                "provider": "virustotal",
                "observable_type": observable_type,
                "observable": value,
                "state": "not_referenced",
            }

        if response.status_code == 429:
            return {
                "provider": "virustotal",
                "observable_type": observable_type,
                "observable": value,
                "state": "quota_reached",
            }

        if response.status_code in (401, 403):
            return {
                "provider": "virustotal",
                "observable_type": observable_type,
                "observable": value,
                "state": "error",
                "error": "invalid_api_key",
            }

        if response.status_code == 400:
            return {
                "provider": "virustotal",
                "observable_type": observable_type,
                "observable": value,
                "state": "error",
                "error": "invalid_request",
            }

        response.raise_for_status()

        attributes = response.json()["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})

        return {
            "provider": "virustotal",
            "observable_type": observable_type,
            "observable": value,
            "state": "enriched",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation"),
            "last_analysis_date": attributes.get("last_analysis_date"),
        }

    except requests.Timeout:
        return {
            "provider": "virustotal",
            "observable_type": observable_type,
            "observable": value,
            "state": "pending",
            "error": "timeout",
        }

    except requests.RequestException as error:
        return {
            "provider": "virustotal",
            "observable_type": observable_type,
            "observable": value,
            "state": "pending",
            "error": str(error),
        }


def check_ip(ip_address: str) -> dict:
    return _check_observable("ip", ip_address)


def check_url(url: str) -> dict:
    return _check_observable("url", url)


def check_sha256(sha256: str) -> dict:
    return _check_observable("sha256", sha256)