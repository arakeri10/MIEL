"""Point d'entrée du pipeline MIEL (`python -m app`).

Le programme lit les nouveaux événements Cowrie, les normalise et affiche le
payload destiné au futur adaptateur PostgreSQL.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from app.database.database import build_database_payload
from app.enrichment.enrichment import enrich_records, initialize_service
from app.parsing.parsing import extract_events, read_new_events

# Racine du dépôt : les chemins relatifs du .env sont résolus depuis ce dossier.
REPO_DIR = Path(__file__).resolve().parent.parent

LOGGER = logging.getLogger("miel.pipeline")


def _display_path(path: Path) -> str:
    """Affiche uniquement le nom du fichier dans les messages console."""
    return Path(path).name


def _configured_path(name: str) -> Path | None:
    """Lit un chemin configuré dans l'environnement ou .env et le résout."""
    configured = os.getenv(name)
    if not configured:
        return None
    path = Path(configured)
    return path if path.is_absolute() else (REPO_DIR / path).resolve()


def _configure_logging() -> None:
    """Logs sur la console (docker compose logs) et, si LOG_FILE est défini, dans un fichier."""
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    log_file = _configured_path("LOG_FILE")
    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def touch_heartbeat() -> None:
    """Met à jour le fichier HEARTBEAT_PATH, lu par le healthcheck Docker.

    Sans HEARTBEAT_PATH (exécution locale), ne fait rien.
    """
    heartbeat = os.getenv("HEARTBEAT_PATH")
    if not heartbeat:
        return
    try:
        Path(heartbeat).touch()
    except OSError as exc:
        LOGGER.warning("Heartbeat impossible à écrire (%s) : %s", heartbeat, exc)


def process_once(log_path: Path, offset_path: Path, service: Any) -> int:
    """Process the newly available log entries and return the record count."""
    # Le lecteur avance l'offset uniquement sur les lignes complètes afin de
    # pouvoir reprendre proprement après un redémarrage.
    LOGGER.info("Lecture du journal Cowrie %s", _display_path(log_path))
    print("\n--- Lecture Cowrie ---")
    try:
        events = read_new_events(log_path, offset_path)
    except OSError:
        LOGGER.exception("Impossible de lire le journal Cowrie %s", _display_path(log_path))
        raise
    if not events:
        LOGGER.info("Aucun nouvel événement Cowrie")
        print("Aucun nouvel événement.")
        return 0

    print("\n--- Extraction et normalisation ---")
    normalized_events = extract_events(events)
    enrich_records(normalized_events, service)
    payload = build_database_payload(normalized_events)
    LOGGER.info(
        "%d événement(s) lu(s), %d record(s) extrait(s)",
        len(events),
        len(normalized_events),
    )
    print(f"{len(events)} événement(s) lu(s), {len(normalized_events)} record(s) à transmettre.")

    print("\n--- Payload pour la base de données ---")
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    return len(normalized_events)


def parse_args() -> argparse.Namespace:
    """Construit les options CLI configurées depuis le fichier .env."""
    load_dotenv(REPO_DIR / ".env")
    load_dotenv()
    parser = argparse.ArgumentParser(description="Lecture et normalisation des logs Cowrie")
    parser.add_argument(
        "--log-path",
        type=Path,
        default=_configured_path("COWRIE_LOG_PATH"),
        help="chemin du fichier JSONL Cowrie (défini par COWRIE_LOG_PATH dans .env)",
    )
    parser.add_argument(
        "--offset-path",
        type=Path,
        default=_configured_path("OFFSET_PATH"),
        help="fichier contenant l'offset de lecture (défini par OFFSET_PATH dans .env)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="traite le fichier une fois puis s'arrête",
    )
    args = parser.parse_args()

    if args.log_path is None:
        parser.error(
            "Chemin des logs Cowrie introuvable. "
            "Définissez COWRIE_LOG_PATH dans le fichier .env ou passez --log-path."
        )
    if args.offset_path is None:
        parser.error(
            "Chemin de l'offset introuvable. "
            "Définissez OFFSET_PATH dans le fichier .env ou passez --offset-path."
        )
    return args


def main() -> int:
    args = parse_args()
    _configure_logging()
    LOGGER.info("Démarrage du pipeline")
    service = initialize_service()

    poll_interval = float(os.getenv("POLL_INTERVAL_SECONDS", "2"))
    if poll_interval <= 0:
        LOGGER.error("POLL_INTERVAL_SECONDS doit être supérieur à zéro")
        return 2

    if not args.log_path.exists():
        if args.once:
            LOGGER.error("Fichier Cowrie introuvable : %s", _display_path(args.log_path))
            return 1
        
        LOGGER.info(
            "En attente du fichier Cowrie %s (aucune connexion reçue pour l'instant)",
            _display_path(args.log_path),
        )

    try:
        while not args.once and not args.log_path.exists():
            touch_heartbeat()
            time.sleep(poll_interval)
        while True:
            touch_heartbeat()
            process_once(args.log_path, args.offset_path, service)
            if args.once:
                LOGGER.info("Arrêt du pipeline après un traitement")
                return 0
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        LOGGER.info("Arrêt du pipeline.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
