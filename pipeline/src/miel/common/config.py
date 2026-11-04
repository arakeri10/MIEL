import os
from dataclasses import dataclass

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    vt_api_key: str | None
    abuseipdb_api_key: str | None
    enrichment_timeout: float


def load_settings() -> Settings:
    """
    Loads the application configuration once at startup.
    """

    load_dotenv()

    timeout = float(
        os.getenv("ENRICHMENT_TIMEOUT_SECONDS", "15")
    )

    if timeout <= 0:
        raise ValueError(
            "ENRICHMENT_TIMEOUT_SECONDS must be greater than zero"
        )

    return Settings(
        vt_api_key=os.getenv("VT_API_KEY"),
        abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY"),
        enrichment_timeout=timeout,
    )