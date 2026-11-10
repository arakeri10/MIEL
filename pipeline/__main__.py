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

LOGGER = logging.getLogger("miel.pipeline")


def _display_path(path: Path) -> str:
    """Affiche uniquement le nom du fichier dans les messages console."""
    return Path(path).name


def _utc_now() -> str:
    """Retourne l'heure courante au format UTC utilisé par le payload."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _configured_path(name: str, default: Path) -> Path:
    """Lit un chemin du .env et le résout depuis la racine du dépôt."""
    configured = os.getenv(name)
    if not configured:
        return default
    path = Path(configured)
    return path if path.is_absolute() else PIPELINE_DIR.parent / path


def build_database_payload(normalized_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the versioned payload exchanged with the database adapter."""
    # Les champs enrichments et qualifications sont réservés aux étapes CTI
    # et qualification, qui pourront compléter ce contrat plus tard.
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
                "enrichments": [],
                "qualifications": [],
            }
            for item in normalized_events
        ],
    }


def process_once(log_path: Path, offset_path: Path) -> int:
    """Process the newly available log entries and return the record count."""
    # Le lecteur avance l'offset uniquement sur les lignes complètes afin de
    # pouvoir reprendre proprement après un redémarrage.
    print("\n--- Lecture Cowrie ---")
    events = read_new_events(log_path, offset_path)
    if not events:
        print("Aucun nouvel événement.")
        return 0

    print("\n--- Extraction et normalisation ---")
    normalized_events = extract_events(events)
    payload = build_database_payload(normalized_events)
    print(f"{len(events)} événement(s) lu(s), {len(normalized_events)} record(s) à transmettre.")

    print("\n--- Payload pour la base de données ---")
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    return len(normalized_events)


def parse_args() -> argparse.Namespace:
    """Construit les options CLI, avec les variables Docker comme valeurs par défaut."""
    load_dotenv(PIPELINE_DIR.parent / ".env")
    parser = argparse.ArgumentParser(description="Lecture et normalisation des logs Cowrie")
    parser.add_argument(
        "--log-path",
        type=Path,
        default=_configured_path(
            "COWRIE_LOG_PATH",
            PIPELINE_DIR / "tests" / "fixtures" / "cowrie-sample.txt",
        ),
        help="chemin du fichier JSONL Cowrie",
    )
    parser.add_argument(
        "--offset-path",
        type=Path,
        default=_configured_path("OFFSET_PATH", PIPELINE_DIR / ".offset"),
        help="fichier contenant l'offset de lecture",
    )
    parser.add_argument("--once", action="store_true", help=argparse.SUPPRESS)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if not args.log_path.exists():
        LOGGER.error("Fichier Cowrie introuvable : %s", _display_path(args.log_path))
        return 1

    process_once(args.log_path, args.offset_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
