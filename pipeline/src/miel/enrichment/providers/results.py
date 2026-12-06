from datetime import datetime, timezone


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def build_result(
    provider: str,
    observable_id: int,
    status: str,
    requested_at: str,
    data: dict | None = None,
    error: str | None = None,
) -> dict:
    """Génère le résultat commun à tous les fournisseurs CTI."""
    return {
        "observable_id": observable_id,
        "provider": provider,
        "status": status,
        "requested_at": requested_at,
        "completed_at": utc_now(),
        "data": data or {},
        "error": error,
        "cache_hit": False,
    }
