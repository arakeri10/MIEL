"""Payload versionné transmis à l'adaptateur PostgreSQL."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _utc_now() -> str:
    """Retourne l'heure courante au format UTC utilisé par le payload."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_database_payload(normalized_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the versioned payload exchanged with the database adapter."""
    return {
        "schema_version": "1.0",
        "source": "miel-pipeline",
        "generated_at": _utc_now(),
        "records": [
            {
                "session": item["session"],
                "event": item["event"],
                "observables": item["observables"],
                "artifacts": item["artifacts"],
                "enrichments": item["enrichments"],
                "qualifications": item["qualifications"],
            }
            for item in normalized_events
        ],
    }
