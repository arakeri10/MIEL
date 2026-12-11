"""Configuration du rapport journalier (variables d'environnement, puis .env).

Le rapport tourne sur l'hôte (cron ou à la demande), hors du réseau Docker :
le nom ``postgres`` n'y est pas résolvable et le port n'est pas publié. Sans
``MIEL_REPORT_DB_HOST``, l'adresse du conteneur PostgreSQL est donc lue avec
``docker inspect`` à chaque lancement (elle peut changer après un redémarrage).

Variables (l'environnement l'emporte sur le .env) :
    MIEL_REPORT_DB_HOST        adresse de PostgreSQL (défaut : résolue via Docker)
    MIEL_REPORT_DB_PORT        port (défaut 5432)
    MIEL_REPORT_PG_CONTAINER   conteneur à inspecter (défaut miel-postgres-1)
    POSTGRES_DB                base (défaut miel)
    MIEL_APP_USER              compte applicatif (défaut miel_app)
    MIEL_APP_PASSWORD          mot de passe du compte applicatif
    MIEL_REPORT_TZ             fuseau des journées du rapport (défaut Europe/Paris)
    MIEL_REPORT_DIR            dossier des rapports (défaut <dépôt>/reports)
    MIEL_REPORT_TOP            nombre d'attaquants listés (défaut 10)
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

REPO_DIR = Path(__file__).resolve().parents[2]
DEFAULT_CONTAINER = "miel-postgres-1"


@dataclass(frozen=True)
class ReportConfig:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str = field(repr=False)
    timezone: str
    output_dir: Path
    top_n: int


def resolve_container_ip(container: str) -> str:
    """Première adresse IP du conteneur sur ses réseaux Docker."""
    result = subprocess.run(
        ["docker", "inspect", container, "--format",
         "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"],
        capture_output=True, text=True, timeout=15, check=True,
    )
    addresses = result.stdout.split()
    if not addresses:
        raise RuntimeError(f"aucune adresse IP pour le conteneur {container}")
    return addresses[0]


def load_config(env: dict[str, str] | None = None,
                env_file: Path = REPO_DIR / ".env") -> ReportConfig:
    """Construit la configuration ; ``env`` remplace os.environ (tests)."""
    values = {k: v or "" for k, v in dotenv_values(env_file).items()} if env_file.exists() else {}
    values.update(os.environ if env is None else env)

    host = values.get("MIEL_REPORT_DB_HOST") or resolve_container_ip(
        values.get("MIEL_REPORT_PG_CONTAINER") or DEFAULT_CONTAINER)
    return ReportConfig(
        db_host=host,
        db_port=int(values.get("MIEL_REPORT_DB_PORT") or 5432),
        db_name=values.get("POSTGRES_DB") or "miel",
        db_user=values.get("MIEL_APP_USER") or "miel_app",
        db_password=values.get("MIEL_APP_PASSWORD", ""),
        timezone=values.get("MIEL_REPORT_TZ") or "Europe/Paris",
        output_dir=Path(values.get("MIEL_REPORT_DIR") or REPO_DIR / "reports"),
        top_n=int(values.get("MIEL_REPORT_TOP") or 10),
    )
