"""Lecture des données du rapport journalier (PostgreSQL, lecture seule).

Toutes les requêtes portent sur une période [start, end[ (bornes timestamptz)
et s'exécutent dans une seule transaction REPEATABLE READ en lecture seule :
les six sections décrivent donc le même instantané de la base.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row

from app.enrichment.enrichment import DEFAULT_PROVIDER_TYPES
from app.reporting.config import ReportConfig

STATEMENT_TIMEOUT_MS = 55_000  # le rapport complet doit tenir en 60 s (CdC §8)
DOWNLOAD_EVENT_TYPES = ("file_download", "file_download_failed", "file_upload")
IOC_CLASSES = ("malicious", "suspicious")


def connect_readonly(config: ReportConfig) -> psycopg.Connection:
    """Connexion dont toute écriture est refusée par le serveur."""
    conn = psycopg.connect(
        host=config.db_host, port=config.db_port, dbname=config.db_name,
        user=config.db_user, password=config.db_password,
        connect_timeout=5, application_name="miel-reporting",
        options=f"-c default_transaction_read_only=on -c statement_timeout={STATEMENT_TIMEOUT_MS}",
    )
    conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
    return conn


# Dernière qualification de chaque observable apparu pendant la période.
_NEW_QUALIFIED = """
    SELECT DISTINCT ON (q.observable_type, q.normalized_value)
           q.observable_type AS type, q.normalized_value AS value,
           q.classification, q.rule_id, q.rule_version, q.reason, q.evidence,
           o.first_seen, o.occurrences
      FROM observables o
      JOIN qualifications q
        ON q.observable_type = o.type AND q.normalized_value = o.normalized_value
     WHERE o.first_seen >= %(start)s AND o.first_seen < %(end)s
     ORDER BY q.observable_type, q.normalized_value, q.qualified_at DESC
"""

_METRICS = f"""
    WITH se AS (
        SELECT count(*) AS sessions, count(DISTINCT src_ip) AS source_ips
          FROM sessions WHERE started_at >= %(start)s AND started_at < %(end)s
    ), ev AS (
        SELECT count(*) AS events,
               count(*) FILTER (WHERE event_type = 'login_success') AS login_success,
               count(*) FILTER (WHERE event_type = 'login_failed')  AS login_failed,
               count(*) FILTER (WHERE event_type = 'command_input') AS commands
          FROM events WHERE occurred_at >= %(start)s AND occurred_at < %(end)s
    ), ob AS (
        SELECT count(*) AS new_observables
          FROM observables WHERE first_seen >= %(start)s AND first_seen < %(end)s
    ), io AS (
        SELECT count(*) AS new_iocs FROM ({_NEW_QUALIFIED}) x
         WHERE classification IN ('malicious', 'suspicious')
    )
    SELECT * FROM se, ev, ob, io
"""

# Observables liés à un événement de la période (vus ce jour-là).
_ACTIVE_OBSERVABLES = """
    SELECT DISTINCT o.observable_id, o.type, o.normalized_value
      FROM observables o
      JOIN event_observables eo ON eo.observable_id = o.observable_id
      JOIN events e ON e.event_id = eo.event_id
     WHERE e.occurred_at >= %(start)s AND e.occurred_at < %(end)s
"""

_TOP_ATTACKERS = """
    WITH s AS (
        SELECT src_ip, count(*) AS sessions
          FROM sessions WHERE started_at >= %(start)s AND started_at < %(end)s
         GROUP BY src_ip
    ), ev AS (
        SELECT s.src_ip, count(*) AS events,
               count(*) FILTER (WHERE e.event_type = 'login_success') AS login_success,
               count(*) FILTER (WHERE e.event_type = 'login_failed')  AS login_failed,
               count(*) FILTER (WHERE e.event_type = 'command_input') AS commands
          FROM events e
          JOIN sessions s ON s.sensor = e.sensor AND s.session_id = e.session_id
         WHERE e.occurred_at >= %(start)s AND e.occurred_at < %(end)s
         GROUP BY s.src_ip
    )
    SELECT host(s.src_ip) AS ip, s.sessions,
           coalesce(ev.events, 0) AS events,
           coalesce(ev.login_success, 0) AS login_success,
           coalesce(ev.login_failed, 0) AS login_failed,
           coalesce(ev.commands, 0) AS commands,
           (a.data->>'score')::int AS abuse_score,
           a.data->>'country_code' AS country,
           q.classification
      FROM s
      LEFT JOIN ev ON ev.src_ip = s.src_ip
      LEFT JOIN enrichments a
        ON a.provider = 'abuseipdb' AND a.type = 'ip' AND a.normalized_value = host(s.src_ip)
      LEFT JOIN LATERAL (
            SELECT classification FROM qualifications
             WHERE observable_type = 'ip' AND normalized_value = host(s.src_ip)
             ORDER BY qualified_at DESC LIMIT 1) q ON true
     ORDER BY s.sessions DESC, events DESC, ip
     LIMIT %(top)s
"""

# Identifiants et commandes fréquents : mots de passe uniquement masqués, commandes
# tronquées, avec les fonctions SQL déjà utilisées par le dashboard (EF-26).
_TOP_USERNAMES = """
    SELECT u.value AS username, count(*) AS attempts,
           count(*) FILTER (WHERE e.event_type = 'login_success') AS successes
      FROM behavioral_artifacts u
      JOIN events e ON e.event_id = u.event_id
     WHERE u.type = 'username' AND e.occurred_at >= %(start)s AND e.occurred_at < %(end)s
     GROUP BY u.value ORDER BY attempts DESC, username LIMIT %(top)s
"""

_TOP_PASSWORDS = """
    SELECT mask_secret(p.value) AS masked, count(*) AS attempts
      FROM behavioral_artifacts p
      JOIN events e ON e.event_id = p.event_id
     WHERE p.type = 'password_attempt' AND e.occurred_at >= %(start)s AND e.occurred_at < %(end)s
     GROUP BY p.value ORDER BY attempts DESC, masked LIMIT %(top)s
"""

_TOP_COMMANDS = """
    SELECT truncate_for_display(c.value) AS command, count(*) AS n,
           count(DISTINCT s.src_ip) AS source_ips
      FROM behavioral_artifacts c
      JOIN events e ON e.event_id = c.event_id
      JOIN sessions s ON s.sensor = e.sensor AND s.session_id = e.session_id
     WHERE c.type = 'command' AND e.occurred_at >= %(start)s AND e.occurred_at < %(end)s
     GROUP BY c.value ORDER BY n DESC, command LIMIT %(top)s
"""

_FILES = """
    SELECT o.type, o.normalized_value AS value, o.first_seen,
           count(DISTINCT e.event_id) AS events,
           string_agg(DISTINCT e.source_event_type, ', ') AS origin,
           vt.status AS vt_status,
           (vt.data->>'malicious')::int AS vt_malicious,
           (vt.data->>'suspicious')::int AS vt_suspicious,
           q.classification
      FROM observables o
      JOIN event_observables eo ON eo.observable_id = o.observable_id
      JOIN events e ON e.event_id = eo.event_id
      LEFT JOIN enrichments vt
        ON vt.provider = 'virustotal' AND vt.type = o.type AND vt.normalized_value = o.normalized_value
      LEFT JOIN LATERAL (
            SELECT classification FROM qualifications
             WHERE observable_type = o.type AND normalized_value = o.normalized_value
             ORDER BY qualified_at DESC LIMIT 1) q ON true
     WHERE o.type IN ('sha256', 'url')
       AND e.occurred_at >= %(start)s AND e.occurred_at < %(end)s
     GROUP BY o.observable_id, vt.provider, vt.type, vt.normalized_value, q.classification
     ORDER BY coalesce((vt.data->>'malicious')::int, 0) DESC, o.type, o.normalized_value
"""

_QUEUE = """
    SELECT provider, type, coalesce(last_status, 'inconnu') AS last_status,
           count(*) AS pending, min(queued_at) AS oldest, max(attempts) AS max_attempts,
           count(*) FILTER (WHERE queued_at < now() - interval '24 hours') AS older_than_24h
      FROM enrichment_queue
     GROUP BY 1, 2, 3 ORDER BY 1, 2, 3
"""

# Couples (observable vu dans la période, fournisseur attendu) et leur état :
# final (résultat en cache : enriched / not_found), en file (< ou >= 24 h), ou rien.
_COVERAGE = f"""
    WITH obs AS ({_ACTIVE_OBSERVABLES}),
    expected AS (
        SELECT obs.type, obs.normalized_value, p.provider
          FROM obs
          JOIN unnest(%(p_types)s::text[], %(p_providers)s::text[]) AS p(type, provider)
            ON p.type = obs.type
    )
    SELECT x.type,
           count(*) AS expected,
           count(*) FILTER (WHERE en.provider IS NOT NULL) AS final,
           count(*) FILTER (WHERE en.provider IS NULL AND eq.queued_at >= now() - interval '24 hours') AS pending_recent,
           count(*) FILTER (WHERE en.provider IS NULL AND eq.queued_at <  now() - interval '24 hours') AS pending_old,
           count(*) FILTER (WHERE en.provider IS NULL AND eq.provider IS NULL) AS missing
      FROM expected x
      LEFT JOIN enrichments en
        ON en.provider = x.provider AND en.type = x.type AND en.normalized_value = x.normalized_value
      LEFT JOIN enrichment_queue eq
        ON eq.provider = x.provider AND eq.type = x.type AND eq.normalized_value = x.normalized_value
     GROUP BY x.type ORDER BY x.type
"""


def _all(cur, sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    return cur.execute(sql, params).fetchall()


def metrics(cur, start: datetime, end: datetime) -> dict[str, int]:
    """Indicateurs clés d'une période (servent aussi à la comparaison avec la veille)."""
    return dict(cur.execute(_METRICS, {"start": start, "end": end}).fetchone())


def collect(conn: psycopg.Connection, start: datetime, end: datetime,
            previous_start: datetime, top_n: int = 10) -> dict[str, Any]:
    """Toutes les données des six sections pour la période [start, end[."""
    p = {"start": start, "end": end, "top": top_n}
    pairs = [(t, prov) for prov, types in sorted(DEFAULT_PROVIDER_TYPES.items()) for t in types]
    with conn.cursor(row_factory=dict_row) as cur:
        current = metrics(cur, start, end)
        data = {
            "snapshot_at": cur.execute("SELECT now() AS t").fetchone()["t"],
            "last_event_before_end": cur.execute(
                "SELECT max(occurred_at) AS t FROM events WHERE occurred_at < %(end)s", p).fetchone()["t"],
            "current": current,
            "previous": metrics(cur, previous_start, start),
            "events_by_type": {r["event_type"]: r["n"] for r in _all(cur, """
                SELECT event_type, count(*) AS n FROM events
                 WHERE occurred_at >= %(start)s AND occurred_at < %(end)s
                 GROUP BY 1 ORDER BY 2 DESC, 1""", p)},
            "sessions_by_protocol": {r["protocol"]: r["n"] for r in _all(cur, """
                SELECT coalesce(protocol, 'inconnu') AS protocol, count(*) AS n FROM sessions
                 WHERE started_at >= %(start)s AND started_at < %(end)s
                 GROUP BY 1 ORDER BY 2 DESC, 1""", p)},
            "new_observables_by_type": {r["type"]: r["n"] for r in _all(cur, """
                SELECT type, count(*) AS n FROM observables
                 WHERE first_seen >= %(start)s AND first_seen < %(end)s
                 GROUP BY 1 ORDER BY 1""", p)},
            "active_observables_by_type": {r["type"]: r["n"] for r in _all(
                cur, f"SELECT type, count(*) AS n FROM ({_ACTIVE_OBSERVABLES}) a GROUP BY 1 ORDER BY 1", p)},
            "new_iocs": _all(cur, f"""
                SELECT * FROM ({_NEW_QUALIFIED}) x WHERE classification IN ('malicious', 'suspicious')
                 ORDER BY classification = 'malicious' DESC, type, value""", p),
            "top_attackers": _all(cur, _TOP_ATTACKERS, p),
            "top_usernames": _all(cur, _TOP_USERNAMES, p),
            "top_passwords": _all(cur, _TOP_PASSWORDS, p),
            "top_commands": _all(cur, _TOP_COMMANDS, p),
            # Résultats CTI reçus dans la journée : minorant des appels API (le cache
            # ne garde que le dernier résultat par observable et par fournisseur).
            "api_results": {r["provider"]: r["n"] for r in _all(cur, """
                SELECT provider, count(*) AS n FROM enrichments
                 WHERE fetched_at >= %(start)s AND fetched_at < %(end)s
                 GROUP BY 1 ORDER BY 1""", p)},
            "download_events": {r["event_type"]: r["n"] for r in _all(cur, """
                SELECT event_type, count(*) AS n FROM events
                 WHERE event_type = ANY(%(types)s)
                   AND occurred_at >= %(start)s AND occurred_at < %(end)s
                 GROUP BY 1 ORDER BY 1""", {**p, "types": list(DOWNLOAD_EVENT_TYPES)})},
            "files": _all(cur, _FILES, p),
            "queue": _all(cur, _QUEUE, p),
            "coverage": _all(cur, _COVERAGE, {**p, "p_types": [t for t, _ in pairs],
                                              "p_providers": [prov for _, prov in pairs]}),
        }
    conn.rollback()  # fin de la transaction en lecture seule
    return data
