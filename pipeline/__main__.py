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
    """Affiche les chemins locaux à partir de la racine MIEL_PPE."""
    path = Path(path).resolve()
    repository_root = next(
        (parent for parent in path.parents if parent.name == "MIEL_PPE"),
        None,
    )
    if repository_root is not None:
        return str(path.relative_to(repository_root))
    return str(path)


def _utc_now() -> str:
    """Retourne l'heure courante au format UTC utilisé par le payload."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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
    parser = argparse.ArgumentParser(description="Lecture et normalisation des logs Cowrie")
    parser.add_argument(
        "--log-path",
        type=Path,
        default=Path(
            os.getenv(
                "COWRIE_LOG_PATH",
                str(PIPELINE_DIR / "tests" / "fixtures" / "cowrie-sample.txt"),
            )
        ),
        help="chemin du fichier JSONL Cowrie",
    )
    parser.add_argument(
        "--offset-path",
        type=Path,
        default=Path(os.getenv("OFFSET_PATH", str(PIPELINE_DIR / ".offset"))),
        help="fichier contenant l'offset de lecture",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="traite le fichier une fois puis s'arrête",
    )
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

    poll_interval = float(os.getenv("POLL_INTERVAL_SECONDS", "2"))
    if poll_interval <= 0:
        LOGGER.error("POLL_INTERVAL_SECONDS doit être supérieur à zéro")
        return 2

    while True:
        process_once(args.log_path, args.offset_path)
        if args.once:
            return 0
        # En mode Docker, on attend l'arrivée de nouvelles lignes dans le log.
        time.sleep(poll_interval)


if __name__ == "__main__":
    raise SystemExit(main())
