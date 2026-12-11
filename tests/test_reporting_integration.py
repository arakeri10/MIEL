"""Rapport journalier sur la vraie base MIEL, en lecture seule (ignoré si la base est injoignable)."""

import time
from datetime import date
from zoneinfo import ZoneInfo

import psycopg
import pytest

from app.reporting.config import load_config
from app.reporting.generator import day_bounds, generate_report
from app.reporting.queries import connect_readonly
from app.reporting.render import SECTION_TITLES, TARGET_SECONDS

DAY_WITH_DATA = date(2026, 12, 9)
TZ = ZoneInfo("Europe/Paris")


@pytest.fixture(scope="module")
def conn():
    try:
        connection = connect_readonly(load_config())
    except Exception as exc:  # noqa: BLE001 — poste de dev sans la stack : test ignoré
        pytest.skip(f"base MIEL injoignable : {type(exc).__name__}")
    yield connection
    connection.close()


@pytest.fixture(scope="module")
def real_report(conn, tmp_path_factory):
    started = time.perf_counter()
    result = generate_report(conn, DAY_WITH_DATA, tmp_path_factory.mktemp("reports"), TZ)
    return result.path.read_text(encoding="utf-8"), time.perf_counter() - started


def _day_values(conn, sql):
    start, end = day_bounds(DAY_WITH_DATA, TZ)
    rows = conn.execute(sql, (start, end)).fetchall()
    conn.rollback()
    return rows


def test_connection_refuses_any_write(conn):
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        conn.execute("UPDATE sessions SET event_count = event_count WHERE false")
    conn.rollback()
    print("UPDATE refuse par le serveur : ReadOnlySqlTransaction")


def test_real_report_has_six_sections_and_meets_60s(conn, real_report):
    text, elapsed = real_report
    assert all(f"## {title}" in text for title in SECTION_TITLES)
    assert "Aucun événement collecté" not in text
    assert elapsed < TARGET_SECONDS
    sessions = _day_values(conn, "SELECT count(*) FROM sessions WHERE started_at >= %s AND started_at < %s")[0][0]
    assert f"| Sessions | {sessions} |" in text
    print(f"rapport {DAY_WITH_DATA} : {sessions} sessions, genere en {elapsed:.2f} s")


def test_real_report_never_shows_a_clear_password(conn, real_report):
    text, _ = real_report
    rows = _day_values(conn, """
        SELECT a.type, a.value FROM behavioral_artifacts a JOIN events e ON e.event_id = a.event_id
         WHERE e.occurred_at >= %s AND e.occurred_at < %s""")
    shown = [v for t, v in rows if t in ("username", "command")]  # affichés légitimement
    passwords = {v for t, v in rows if t == "password_attempt" and len(v) >= 6
                 and not any(v in s for s in shown)}
    assert passwords, "aucun mot de passe testable sur la journee"
    assert not [p for p in passwords if p in text]
    print(f"{len(passwords)} mots de passe reels verifies : aucun en clair dans le rapport")
