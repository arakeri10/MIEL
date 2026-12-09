"""Écriture du payload du pipeline dans PostgreSQL (schéma postgres/migrations/001).

Correspondance payload -> tables :
    session      -> sessions
    event        -> events (event_uid UNIQUE : un événement relu n'est pas dupliqué)
    observables  -> observables + event_observables, via la fonction SQL link_observable()
    artifacts    -> behavioral_artifacts
    enrichments  -> table enrichments, écrite par le cache CTI (app/enrichment), pas ici
    qualifications -> table qualifications (migration 003), une ligne par observable et version de règle

Un lot = une transaction. Chaque record a son propre SAVEPOINT : un record refusé
par une contrainte de la base est journalisé et sauté, le reste du lot est écrit.
Une coupure de connexion, elle, annule tout le lot (l'offset n'avance pas).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

LOGGER = logging.getLogger(__name__)

# eventid Cowrie -> event_type accepté par la base (contrainte events_event_type_chk).
EVENT_TYPES = {
    "cowrie.session.connect": "session_connect",
    "cowrie.session.closed": "session_closed",
    "cowrie.client.version": "client_version",
    "cowrie.client.kex": "client_kex",
    "cowrie.client.fingerprint": "client_fingerprint",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command_input",
    "cowrie.command.failed": "command_failed",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_download.failed": "file_download_failed",
    "cowrie.session.file_upload": "file_upload",
    "cowrie.direct-tcpip.request": "direct_tcpip_request",
}

DEFAULT_SENSOR = "cowrie"


@dataclass
class WriteStats:
    inserted: int = 0
    duplicates: int = 0
    rejected: int = 0


def map_event_type(source_event_type: str) -> str:
    """Traduit l'eventid Cowrie ; tout type inconnu devient 'other'."""
    return EVENT_TYPES.get(source_event_type, "other")


def normalize_sensor(sensor: Any) -> str:
    """Rend le nom du capteur conforme à ^[a-z][a-z0-9_-]*$ (contrainte sessions_sensor_chk)."""
    text = re.sub(r"[^a-z0-9_-]+", "-", str(sensor or "").strip().lower()).strip("-_")
    if not text or not text[0].isalpha():
        text = f"{DEFAULT_SENSOR}-{text}" if text else DEFAULT_SENSOR
    return text


def write_payload(conn: psycopg.Connection, payload: dict[str, Any]) -> WriteStats:
    """Écrit tous les records du payload dans une seule transaction."""
    stats = WriteStats()
    with conn.transaction():
        for record in payload.get("records", []):
            try:
                with conn.transaction():  # SAVEPOINT par record
                    inserted = _write_record(conn, record)
            except (psycopg.DataError, psycopg.IntegrityError, ValueError) as exc:
                stats.rejected += 1
                LOGGER.warning(
                    "Record refusé (event_uid=%s) : %s",
                    record.get("event", {}).get("event_uid"),
                    str(exc).splitlines()[0],
                )
                continue
            if inserted:
                stats.inserted += 1
            else:
                stats.duplicates += 1
    return stats


def strip_nul(value: Any) -> Any:
    """Retire les caractères NUL, refusés par PostgreSQL dans text et jsonb.

    Un attaquant peut en taper dans une commande : sans ce nettoyage, tout
    l'événement serait refusé par la base.
    """
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {strip_nul(k): strip_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [strip_nul(v) for v in value]
    return value


def upsert_qualification(conn: psycopg.Connection, qualification: dict[str, Any]) -> None:
    """Insère ou met à jour une qualification (table qualifications, migration 003).

    Un 'unknown' (API en panne ou quota atteint) n'écrase jamais un
    malicious/suspicious déjà enregistré. Appelée à l'écriture des lots et par
    le rejeu de la file d'attente (app/enrichment/enrichment.py).
    """
    conn.execute(
        "INSERT INTO qualifications (observable_type, normalized_value, rule_id,"
        " rule_version, classification, reason, evidence, qualified_at)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s::timestamptz)"
        " ON CONFLICT (observable_type, normalized_value, rule_id, rule_version)"
        " DO UPDATE SET"
        " classification = EXCLUDED.classification, reason = EXCLUDED.reason,"
        " evidence = EXCLUDED.evidence, qualified_at = EXCLUDED.qualified_at"
        " WHERE EXCLUDED.classification <> 'unknown' OR qualifications.classification = 'unknown'",
        (
            qualification["observable_type"], qualification["observable"],
            qualification["rule_id"], qualification["rule_version"],
            qualification["classification"], qualification["reason"],
            Jsonb(qualification["evidence"]), qualification["qualified_at"],
        ),
    )


def _write_record(conn: psycopg.Connection, record: dict[str, Any]) -> bool:
    """Écrit un record ; renvoie False si l'événement était déjà en base."""
    record = strip_nul(record)
    session = record["session"]
    event = record["event"]
    raw = event.get("raw_event") or {}

    sensor = normalize_sensor(session.get("sensor"))
    session_id = session.get("session_id")
    occurred_at = event.get("occurred_at")
    if not session_id or not session.get("src_ip") or not occurred_at:
        raise ValueError("session_id, src_ip ou horodatage manquant")

    source_event_type = str(event.get("source_event_type") or event.get("event_type") or "unknown")
    event_type = map_event_type(source_event_type)

    # Session : créée au premier événement vu, complétée ensuite si des champs manquaient.
    # started_at, last_event_at et event_count sont tenus à jour par le trigger de events.
    conn.execute(
        """
        INSERT INTO sessions (sensor, session_id, protocol, src_ip, src_port,
                              dst_ip, dst_port, client_version, started_at)
        VALUES (%s, %s, %s, %s::inet, %s, %s::inet, %s, %s, %s::timestamptz)
        ON CONFLICT (sensor, session_id) DO UPDATE SET
            protocol       = COALESCE(sessions.protocol, EXCLUDED.protocol),
            src_port       = COALESCE(sessions.src_port, EXCLUDED.src_port),
            dst_ip         = COALESCE(sessions.dst_ip, EXCLUDED.dst_ip),
            dst_port       = COALESCE(sessions.dst_port, EXCLUDED.dst_port),
            client_version = COALESCE(sessions.client_version, EXCLUDED.client_version)
        """,
        (
            sensor,
            session_id,
            raw.get("protocol"),
            session["src_ip"],
            session.get("src_port"),
            raw.get("dst_ip"),
            session.get("dst_port"),
            raw.get("version") if event_type == "client_version" else None,
            occurred_at,
        ),
    )

    row = conn.execute(
        """
        INSERT INTO events (event_uid, sensor, session_id, event_type,
                            source_event_type, occurred_at, raw_event)
        VALUES (%s, %s, %s, %s, %s, %s::timestamptz, %s)
        ON CONFLICT (event_uid) DO NOTHING
        RETURNING event_id
        """,
        (event["event_uid"], sensor, session_id, event_type, source_event_type,
         occurred_at, Jsonb(raw)),
    ).fetchone()
    if row is None:
        return False  # déjà en base (relecture après redémarrage)
    event_id = row[0]

    if event_type == "session_closed":
        conn.execute(
            "UPDATE sessions SET ended_at = GREATEST(COALESCE(ended_at, %s::timestamptz), %s::timestamptz)"
            " WHERE sensor = %s AND session_id = %s",
            (occurred_at, occurred_at, sensor, session_id),
        )

    for observable in record.get("observables", []):
        conn.execute(
            "SELECT link_observable(%s, %s, %s, %s)",
            (event_id, observable["type"], observable["value"], observable["normalized_value"]),
        )

    for artifact in record.get("artifacts", []):
        conn.execute(
            "INSERT INTO behavioral_artifacts (event_id, type, value) VALUES (%s, %s, %s)"
            " ON CONFLICT DO NOTHING",
            (event_id, artifact["type"], artifact["value"]),
        )

    for qualification in record.get("qualifications", []):
        upsert_qualification(conn, qualification)
    return True
