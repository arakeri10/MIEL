#!/usr/bin/env python3
"""Purge des données brutes plus anciennes que RETENTION_JOURS (ENF-25 / CdC §5).

Périmètre purgé (données brutes) : sessions et, dans l'ordre des clés étrangères,
event_observables -> behavioral_artifacts -> events -> sessions.
Conservés (CdC §5, CONTEXTE.md §7 : IoCs et agrégats réutilisés en phase 2) :
observables, qualifications, enrichments, enrichment_queue.

Âge d'une session = date de l'attaque, COALESCE(last_event_at, ended_at, started_at),
jamais created_at (date d'ingestion). Une session n'est purgée que si aucun de ses
événements n'est plus récent que la limite : rien de plus jeune que N jours n'est supprimé.

Par défaut : simulation (--dry-run, aucune instruction DELETE envoyée, ROLLBACK).
Suppression réelle uniquement avec --execute.

Configuration : RETENTION_JOURS (environnement, sinon .env à la racine du dépôt, défaut 90),
MIEL_PG_CONTAINER (défaut miel-postgres-1).

Usage : python3 scripts/purge_retention.py [--dry-run | --execute]
"""

import argparse
import logging
import os
import subprocess
import sys
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
DEFAULT_RETENTION_JOURS = 90
log = logging.getLogger("miel.purge")


def retention_jours() -> int:
    """RETENTION_JOURS depuis l'environnement, sinon .env ; seule cette clé est lue."""
    value = os.environ.get("RETENTION_JOURS")
    if value is None and ENV_FILE.is_file():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            key, sep, val = line.partition("=")
            if sep and key.strip() == "RETENTION_JOURS":
                value = val.strip().strip("'\"")
    if value is None or value == "":
        return DEFAULT_RETENTION_JOURS
    jours = int(value)
    if jours < 1:
        raise ValueError(f"RETENTION_JOURS doit être >= 1 (reçu {jours})")
    return jours


def build_sql(jours: int, execute: bool) -> str:
    limite = f"now() - make_interval(days => {jours})"
    sql = f"""
BEGIN;
SET LOCAL lock_timeout = '10s';
CREATE TEMP TABLE purge_sessions ON COMMIT DROP AS
  SELECT s.sensor, s.session_id FROM sessions s
  WHERE COALESCE(s.last_event_at, s.ended_at, s.started_at) < {limite}
    AND NOT EXISTS (SELECT 1 FROM events e
                    WHERE e.sensor = s.sensor AND e.session_id = s.session_id
                      AND e.occurred_at >= {limite});
CREATE TEMP TABLE purge_events ON COMMIT DROP AS
  SELECT e.event_id FROM events e JOIN purge_sessions USING (sensor, session_id);
SELECT 'limite|' || {limite};
SELECT 'session_la_plus_ancienne|' || coalesce(min(COALESCE(last_event_at, ended_at, started_at))::text, '-') FROM sessions;
SELECT 'sessions_total|' || count(*) FROM sessions;
SELECT 'a_purger_sessions|' || count(*) FROM purge_sessions;
SELECT 'a_purger_events|' || count(*) FROM purge_events;
SELECT 'a_purger_event_observables|' || count(*) FROM event_observables WHERE event_id IN (SELECT event_id FROM purge_events);
SELECT 'a_purger_behavioral_artifacts|' || count(*) FROM behavioral_artifacts WHERE event_id IN (SELECT event_id FROM purge_events);
"""
    if not execute:
        return sql + "ROLLBACK;\n"
    return sql + """
WITH d AS (DELETE FROM event_observables WHERE event_id IN (SELECT event_id FROM purge_events) RETURNING 1)
  SELECT 'supprime_event_observables|' || count(*) FROM d;
WITH d AS (DELETE FROM behavioral_artifacts WHERE event_id IN (SELECT event_id FROM purge_events) RETURNING 1)
  SELECT 'supprime_behavioral_artifacts|' || count(*) FROM d;
WITH d AS (DELETE FROM events WHERE event_id IN (SELECT event_id FROM purge_events) RETURNING 1)
  SELECT 'supprime_events|' || count(*) FROM d;
WITH d AS (DELETE FROM sessions s USING purge_sessions p
           WHERE s.sensor = p.sensor AND s.session_id = p.session_id RETURNING 1)
  SELECT 'supprime_sessions|' || count(*) FROM d;
COMMIT;
"""


def run_psql(sql: str) -> list[tuple[str, str]]:
    container = os.environ.get("MIEL_PG_CONTAINER", "miel-postgres-1")
    cmd = ["docker", "exec", "-i", "-u", "postgres", container,
           "psql", "-U", "miel_admin", "-d", "miel", "-v", "ON_ERROR_STOP=1", "-At", "-q"]
    proc = subprocess.run(cmd, input=sql, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"psql a échoué (code {proc.returncode}) : {proc.stderr.strip()}")
    return [tuple(line.split("|", 1)) for line in proc.stdout.splitlines() if "|" in line]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="simulation (défaut)")
    mode.add_argument("--execute", action="store_true", help="suppression réelle")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        jours = retention_jours()
        mode_txt = "EXECUTE" if args.execute else "DRY-RUN"
        log.info("Début purge rétention : mode=%s RETENTION_JOURS=%d", mode_txt, jours)
        for key, value in run_psql(build_sql(jours, args.execute)):
            log.info("%s = %s", key, value)
        log.info("Fin purge rétention (%s)%s", mode_txt,
                 "" if args.execute else " : aucune donnée modifiée (ROLLBACK)")
        return 0
    except Exception as exc:  # journalisé pour purge.log, code retour non nul pour cron
        log.error("Échec purge rétention : %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
