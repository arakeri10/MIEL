"""Point d'entrée du pipeline MIEL.

Le programme lit les nouveaux événements Cowrie, les normalise et affiche le
payload destiné au futur adaptateur PostgreSQL.
"""

from __future__ import annotations
import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

# Le projet utilise une arborescence src, y compris lorsque le script est
# lancé directement avec `python __main__.py`.
PIPELINE_DIR = Path(__file__).resolve().parent
SRC_PATH = PIPELINE_DIR / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from miel.extraction import extract_events
from miel.ingestion.reader import read_new_events
from enrichment import enrich_records, initialize_service

LOGGER = logging.getLogger("miel.pipeline")


def _display_path(path: Path) -> str:
    """Affiche uniquement le nom du fichier dans les messages console."""
    return Path(path).name


def _utc_now() -> str:
    """Retourne l'heure courante au format UTC utilisé par le payload."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _configured_path(name: str) -> Path | None:
    """Lit un chemin configuré dans l'environnement ou .env et le résout."""
    configured = os.getenv(name)
    if not configured:
        return None
    path = Path(configured)
    return path if path.is_absolute() else (PIPELINE_DIR.parent / path).resolve()


def _configure_logging() -> None:
    """Configure le journal du pipeline dans le fichier défini par LOG_FILE."""
    configured_log_file = os.getenv("LOG_FILE")
    log_path = (
        Path(configured_log_file)
        if configured_log_file
        else PIPELINE_DIR / "logs" / "pipeline.log"
    )
    if not log_path.is_absolute():
        log_path = (PIPELINE_DIR.parent / log_path).resolve()
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[logging.FileHandler(log_path, encoding="utf-8")],
        force=True,
    )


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
    load_dotenv(PIPELINE_DIR.parent / ".env")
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

    if not args.log_path.exists():
        LOGGER.error("Fichier Cowrie introuvable : %s", _display_path(args.log_path))
        return 1

    poll_interval = float(os.getenv("POLL_INTERVAL_SECONDS", "2"))
    if poll_interval <= 0:
        LOGGER.error("POLL_INTERVAL_SECONDS doit être supérieur à zéro")
        return 2

    try:
        while True:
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
