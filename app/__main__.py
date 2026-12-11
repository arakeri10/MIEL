"""Point d'entrée du pipeline MIEL (`python -m app`).

Le programme lit les nouveaux événements Cowrie, les normalise, les enrichit et
les écrit dans PostgreSQL. Avec --no-db, il affiche le payload au lieu de l'écrire
(lancement local ou démo sans base).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import psycopg
from dotenv import load_dotenv

from app.database.connection import connect, is_usable
from app.database.database import build_database_payload
from app.database.writer import write_payload
from app.enrichment.enrichment import (
    PostgresEnrichmentCache,
    enrich_records,
    initialize_service,
)
from app.parsing.parsing import (
    extract_events,
    read_new_batch,
    read_new_events,
    save_offset,
)

# Racine du dépôt : les chemins relatifs du .env sont résolus depuis ce dossier.
REPO_DIR = Path(__file__).resolve().parent.parent

LOGGER = logging.getLogger("miel.pipeline")

# Nombre maximal de lignes Cowrie traitées par lot (une transaction par lot).
BATCH_MAX_LINES = 500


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


class Database:
    """Connexion PostgreSQL du pipeline, rouverte automatiquement après une coupure."""

    def __init__(self) -> None:
        self.conn: psycopg.Connection | None = None
        self.service: Any = None
        self._outage_logged = False

    def ensure(self) -> psycopg.Connection | None:
        """Renvoie une connexion utilisable, ou None si la base est injoignable."""
        if is_usable(self.conn):
            return self.conn
        try:
            self.conn = connect()
        except psycopg.OperationalError as exc:
            if not self._outage_logged:
                LOGGER.error("PostgreSQL injoignable, nouvel essai à chaque tour : %s", exc)
                self._outage_logged = True
            return None
        self._outage_logged = False
        self._attach_enrichment_cache()
        return self.conn

    def _attach_enrichment_cache(self) -> None:
        """Branche le cache CTI (table enrichments) sur la connexion courante."""
        if self.service is None:
            return
        cache = self.service.cache
        if isinstance(cache, PostgresEnrichmentCache):
            cache.conn = self.conn
        else:
            self.service.cache = PostgresEnrichmentCache(self.conn, cache.ttl_seconds)


def process_once(
    log_path: Path, offset_path: Path, service: Any, db: Database | None = None
) -> int:
    """Traite les nouvelles lignes Cowrie et renvoie le nombre de records.

    Avec une base (db), l'offset n'est sauvegardé qu'après l'écriture réussie :
    si la base est indisponible, le même lot est relu au tour suivant. Les
    contraintes UNIQUE de la base empêchent les doublons en cas de relecture.
    Sans base (--no-db), le payload est affiché et l'offset avance à la lecture.
    """
    if db is None:
        return _process_without_db(log_path, offset_path, service)

    conn = db.ensure()
    if conn is None:
        return 0

    LOGGER.debug("Lecture du journal Cowrie %s", _display_path(log_path))
    events, start_offset, new_offset = read_new_batch(
        log_path, offset_path, max_lines=BATCH_MAX_LINES
    )
    records = 0
    if events:
        normalized_events = extract_events(events)
        enrich_records(normalized_events, service)
        payload = build_database_payload(normalized_events)
        try:
            stats = write_payload(conn, payload)
        except psycopg.Error as exc:
            LOGGER.error("Écriture en base impossible, lot relu au prochain tour : %s", exc)
            return 0
        records = len(normalized_events)
        LOGGER.info(
            "%d événement(s) lu(s) ; en base : %d ajouté(s), %d déjà présent(s), %d refusé(s)",
            len(events),
            stats.inserted,
            stats.duplicates,
            stats.rejected,
        )
    if new_offset != start_offset:
        save_offset(new_offset, offset_path, announce=False)
    return records


def _process_without_db(log_path: Path, offset_path: Path, service: Any) -> int:
    """Mode --no-db : lit, normalise et affiche le payload sans l'écrire."""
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


def process_queue_tick(service: Any) -> None:
    """Rejoue la file d'attente CTI (ENF-11) : enrichissements quota/erreur en attente.

    Une file en base ne bloque jamais le pipeline : une erreur PostgreSQL est
    journalisée et le tour suivant relance le rejeu.
    """
    try:
        stats = service.process_queue()
    except psycopg.Error as exc:
        LOGGER.error("File d'attente CTI illisible, nouvel essai au prochain tour : %s", exc)
        return
    if stats["processed"]:
        LOGGER.info(
            "File d'attente CTI : %d enrichissement(s) relancé(s), %d abouti(s), %d en attente",
            stats["processed"],
            stats["succeeded"],
            stats["pending"],
        )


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
    parser.add_argument(
        "--no-db",
        action="store_true",
        help="n'écrit pas dans PostgreSQL : affiche le payload (local, démo)",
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
    LOGGER.info("Démarrage du pipeline (%s)", "sans base" if args.no_db else "écriture PostgreSQL")
    db = None if args.no_db else Database()
    service = initialize_service(db.ensure() if db else None)
    if db:
        db.service = service
        if args.once and db.conn is None:
            LOGGER.error("PostgreSQL injoignable : utilisez --no-db pour un lancement sans base")
            return 1

    poll_interval = float(os.getenv("POLL_INTERVAL_SECONDS", "2"))
    if poll_interval <= 0:
        LOGGER.error("POLL_INTERVAL_SECONDS doit être supérieur à zéro")
        return 2

    summary_interval = float(os.getenv("SUMMARY_INTERVAL_SECONDS", "600"))
    if summary_interval <= 0:
        LOGGER.error("SUMMARY_INTERVAL_SECONDS doit être supérieur à zéro")
        return 2

    queue_interval = float(os.getenv("ENRICHMENT_QUEUE_INTERVAL_SECONDS", "300"))
    if queue_interval <= 0:
        LOGGER.error("ENRICHMENT_QUEUE_INTERVAL_SECONDS doit être supérieur à zéro")
        return 2

    if not args.log_path.exists():
        if args.once:
            LOGGER.error("Fichier Cowrie introuvable : %s", _display_path(args.log_path))
            return 1
        
        LOGGER.info(
            "En attente du fichier Cowrie %s (aucune connexion reçue pour l'instant)",
            _display_path(args.log_path),
        )

    total_records = 0
    last_capture = None
    try:
        while not args.once and not args.log_path.exists():
            touch_heartbeat()
            time.sleep(poll_interval)
        last_summary = time.monotonic()
        last_queue = time.monotonic()
        while True:
            touch_heartbeat()
            records = process_once(args.log_path, args.offset_path, service, db)
            if records:
                total_records += records
                last_capture = time.strftime("%H:%M:%S")
            if args.once:
                LOGGER.info("Arrêt du pipeline après un traitement")
                return 0
            if time.monotonic() - last_summary >= summary_interval:
                LOGGER.info(
                    "Récap pipeline : actif, %d enregistrement(s) traité(s) depuis le "
                    "démarrage, dernière capture : %s",
                    total_records,
                    last_capture or "aucune pour l'instant",
                )
                last_summary = time.monotonic()
            if db and time.monotonic() - last_queue >= queue_interval:
                if db.ensure() is not None:
                    process_queue_tick(service)
                last_queue = time.monotonic()
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        LOGGER.info("Arrêt du pipeline.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
