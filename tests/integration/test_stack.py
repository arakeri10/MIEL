"""Tests d'intégration de la stack MIEL complète (Docker Compose).

Ignorés par défaut : ils démarrent de vrais conteneurs. Pour les lancer :

    MIEL_INTEGRATION=1 python -m pytest tests/integration -v

Options :
    MIEL_IT_SSH=1          ajoute le test avec une VRAIE connexion SSH vers le
                           Cowrie local (127.0.0.1 uniquement, aucun login).
    MIEL_IT_KEEP=1         laisse la stack tourner à la fin (sinon down -v).
    MIEL_COMPOSE_PROJECT   nom du projet Compose (défaut : miel-it).

Les tests s'exécutent dans l'ordre du fichier et partagent la même stack.
Ils n'utilisent que des données factices (IP de documentation 198.51.100.77).
"""

from __future__ import annotations

import os
import subprocess
import time
from datetime import UTC, datetime

import miel_stack as stack
import pytest

pytestmark = pytest.mark.skipif(
    os.getenv("MIEL_INTEGRATION") != "1",
    reason="tests d'intégration Docker : définir MIEL_INTEGRATION=1",
)

MARKER_TABLE = "miel_it_marker"


def _now() -> str:
    """Horodatage pour 'docker compose logs --since'."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(scope="module", autouse=True)
def running_stack():
    """Construit et démarre la stack une fois pour tout le module."""
    stack.up(build=True)
    yield
    stack.psql(f"DROP TABLE IF EXISTS {MARKER_TABLE};", check=False)
    if os.getenv("MIEL_IT_KEEP") != "1":
        stack.down(volumes=True)


@pytest.fixture(scope="module")
def shared():
    """Valeurs transmises d'un test à l'autre (session injectée, offset...)."""
    return {}


# --------------------------------------------------------------- démarrage

def test_all_services_become_healthy():
    states = {service: stack.health(service) for service in stack.SERVICES}
    print(f"états : {states}")
    assert all(state == "healthy" for state in states.values()), states


def test_only_expected_ports_are_published_on_expected_addresses():
    bind = stack.settings().get("COWRIE_BIND_ADDR") or "127.0.0.1"
    grafana = stack.docker("port", stack.container_name("grafana"), "3000").stdout
    cowrie = stack.docker("port", stack.container_name("cowrie"), "2222").stdout
    postgres = stack.docker("port", stack.container_name("postgres"), check=False).stdout
    print(f"grafana -> {grafana.strip()} | cowrie ssh -> {cowrie.strip()} | postgres -> {postgres.strip() or 'non publié'}")
    assert all(line.startswith("127.0.0.1:") for line in grafana.split())
    assert all(line.startswith(f"{bind}:") for line in cowrie.split())
    assert postgres.strip() == "", "PostgreSQL ne doit jamais être publié sur l'hôte"


def test_database_schema_is_initialized():
    versions = stack.scalar("SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations;")
    print(f"migrations appliquées : {versions}")
    assert "001" in versions.split(",")


def test_grafana_account_reads_views_but_not_tables():
    count = stack.scalar("SELECT count(*) FROM grafana_attack_events;", user="miel_grafana")
    denied = stack.psql("SELECT count(*) FROM sessions;", user="miel_grafana", check=False)
    print(f"vue grafana_attack_events : {count} ligne(s) ; table sessions : refusée={denied.returncode != 0}")
    assert count.isdigit()
    assert denied.returncode != 0 and "permission denied" in denied.stderr


def test_grafana_datasource_and_dashboard_are_provisioned():
    status, health = stack.grafana_api("/api/datasources/uid/miel-postgres/health")
    search_status, dashboards = stack.grafana_api("/api/search?query=MIEL")
    titles = [d["title"] for d in dashboards or []]
    print(f"datasource : HTTP {status} {health} ; dashboards : {titles}")
    assert status == 200 and health and health.get("status") == "OK"
    assert search_status == 200 and titles


# --------------------------------------- flux Cowrie -> pipeline -> PostgreSQL

def _count(sql: str) -> int:
    return int(stack.scalar(sql) or 0)


def _session_event_count(session: str) -> int:
    return _count(f"SELECT count(*) FROM events WHERE session_id = '{session}';")


def test_injected_cowrie_events_are_written_to_postgres(shared):
    """Sans réseau : une session factice est écrite dans cowrie.json, puis lue en base.

    L'offset n'avance qu'après l'écriture en base : quand il a bougé, les données
    doivent déjà être dans PostgreSQL.
    """
    session, lines = stack.fake_session_lines()
    before = stack.pipeline_offset()
    stack.inject_cowrie_events(lines)
    after, delay = stack.wait_offset_above(before)
    row = stack.scalar(
        "SELECT host(src_ip) || '|' || event_count || '|' || (ended_at IS NOT NULL) || '|' || protocol"
        f" FROM sessions WHERE session_id = '{session}';"
    )
    types = stack.scalar(
        "SELECT string_agg(event_type, ',' ORDER BY event_type) FROM events"
        f" WHERE session_id = '{session}';"
    )
    artifacts = stack.scalar(
        "SELECT string_agg(a.type || '=' || a.value, ',' ORDER BY a.type) FROM behavioral_artifacts a"
        f" JOIN events e USING (event_id) WHERE e.session_id = '{session}';"
    )
    ip_seen = _count(
        "SELECT count(*) FROM observables o JOIN event_observables eo USING (observable_id)"
        f" JOIN events e USING (event_id) WHERE e.session_id = '{session}' AND o.type = 'ip'"
        f" AND o.normalized_value = '{stack.INJECTED_SRC_IP}';"
    )
    print(f"session {session} : offset {before} -> {after} octets en {delay:.2f} s")
    print(f"  sessions : {row}")
    print(f"  events : {types}")
    print(f"  artefacts : {artifacts} ; liens observable IP : {ip_seen}")
    assert row == f"{stack.INJECTED_SRC_IP}|4|true|ssh"
    assert types == "command_input,login_failed,session_closed,session_connect"
    assert artifacts == "command=uname -a,password_attempt=miel-it,username=root"
    assert ip_seen == 4
    shared["session"], shared["lines"] = session, lines


def test_grafana_views_show_injected_session(shared):
    session = shared.get("session")
    assert session, "dépend de test_injected_cowrie_events_are_written_to_postgres"
    events = stack.scalar(
        f"SELECT count(*) FROM grafana_attack_events WHERE session_id = '{session}';",
        user="miel_grafana",
    )
    print(f"vue grafana_attack_events (compte miel_grafana) : {events} ligne(s) pour {session}")
    assert events == "4"


def test_reinjected_events_create_no_duplicates(shared):
    """Les mêmes lignes relues (ex. redémarrage avant sauvegarde de l'offset) : aucun doublon."""
    session = shared.get("session")
    assert session, "dépend de test_injected_cowrie_events_are_written_to_postgres"
    before = stack.pipeline_offset()
    stack.inject_cowrie_events(shared["lines"])
    stack.wait_offset_above(before)
    events = _session_event_count(session)
    counted = stack.scalar(f"SELECT event_count FROM sessions WHERE session_id = '{session}';")
    print(f"après réinjection : {events} événement(s) en base, event_count={counted}")
    assert events == 4 and counted == "4"


def test_invalid_line_does_not_break_pipeline():
    session, lines = stack.fake_session_lines()
    before = stack.pipeline_offset()
    since = _now()
    stack.inject_cowrie_events(["ceci n'est pas du JSON", '["pas", "un", "objet"]', *lines])
    stack.wait_offset_above(before)
    logs = stack.pipeline_logs_since(since)
    events = _session_event_count(session)
    print(f"ligne invalide signalée={'JSON invalide' in logs} ; session valide en base={events} événement(s)")
    assert events == 4
    assert stack.health("pipeline") == "healthy"


@pytest.mark.skipif(os.getenv("MIEL_IT_SSH") != "1",
                    reason="connexion SSH réelle vers Cowrie : définir MIEL_IT_SSH=1")
def test_real_ssh_connection_is_captured_by_cowrie_and_read_by_pipeline():
    """Avec réseau, en local uniquement : bannière SSH vers 127.0.0.1, sans login."""
    before = stack.pipeline_offset()
    start = stack.ssh_probe()
    after, _ = stack.wait_offset_above(before)
    print(f"connexion SSH capturée : offset {before} -> {after} octets "
          f"en {time.monotonic() - start:.2f} s après la connexion")
    assert after > before


# ------------------------------------------------------------- résilience

def test_pipeline_restart_resumes_from_saved_offset():
    before = stack.pipeline_offset()
    events_before = _count("SELECT count(*) FROM events;")
    stack.compose("restart", "pipeline", timeout=120)
    stack.wait_healthy(("pipeline",), timeout=90)
    time.sleep(3)  # au moins un tour de boucle après le redémarrage
    after = stack.pipeline_offset()
    events_after = _count("SELECT count(*) FROM events;")
    print(f"offset avant={before}, après={after} ; événements en base {events_before} -> {events_after}")
    assert after == before
    assert events_after == events_before


def test_events_received_during_postgres_outage_are_not_lost():
    """Base arrêtée : le pipeline n'avance pas l'offset, puis rattrape au retour de la base."""
    session, lines = stack.fake_session_lines()
    before = stack.pipeline_offset()
    stack.compose("stop", "postgres", timeout=120)
    try:
        stack.inject_cowrie_events(lines)
        time.sleep(6)  # plusieurs tours de boucle sans base
        during = stack.pipeline_offset()
    finally:
        stack.compose("start", "postgres", timeout=120)
        stack.wait_healthy(("postgres",), timeout=120)
    _, delay = stack.wait_offset_above(before, timeout=60)
    events = _session_event_count(session)
    print(f"offset pendant la panne={during} (avant={before}) ; rattrapage en {delay:.1f} s ;"
          f" {events} événement(s) en base")
    assert during == before, "l'offset a avancé alors que la base était arrêtée"
    assert events == 4


@pytest.mark.parametrize("service", ["pipeline", "grafana", "cowrie"])
def test_crashed_service_is_restarted_automatically(service):
    restarts = stack.restart_count(service)
    stack.crash(service)
    delay = stack.wait_recovered(service, restarts)
    print(f"{service} : crash -> sain en {delay:.1f} s (redémarrages {restarts} -> {stack.restart_count(service)})")


def test_postgres_crash_recovers_without_data_loss():
    stack.psql(f"CREATE TABLE IF NOT EXISTS {MARKER_TABLE} (note text);"
               f"INSERT INTO {MARKER_TABLE} VALUES ('avant crash');")
    restarts = stack.restart_count("postgres")
    stack.crash("postgres")
    delay = stack.wait_recovered("postgres", restarts)
    rows = stack.scalar(f"SELECT count(*) FROM {MARKER_TABLE};")
    status, health = stack.grafana_api("/api/datasources/uid/miel-postgres/health")
    print(f"postgres rétabli en {delay:.1f} s ; lignes témoin={rows} ; datasource Grafana={health}")
    assert rows == "1"
    assert status == 200 and health.get("status") == "OK"


def test_full_stack_restart_keeps_data_and_offset():
    """Équivalent d'un redémarrage de l'hôte : down (sans -v) puis up."""
    offset = stack.pipeline_offset()
    stack.down(volumes=False)
    stack.up()
    rows = stack.scalar(f"SELECT count(*) FROM {MARKER_TABLE};")
    print(f"après down/up : lignes témoin={rows}, offset {offset} -> {stack.pipeline_offset()}")
    assert rows == "1"
    assert stack.pipeline_offset() == offset


# ---------------------------------------------------------- configuration

def test_missing_secret_blocks_startup(tmp_path):
    env_file = tmp_path / "incomplete.env"
    lines = [f"{k}={v}" for k, v in stack.settings().items()
             if k in {"POSTGRES_DB", "POSTGRES_USER", "MIEL_APP_PASSWORD",
                      "MIEL_GRAFANA_PASSWORD", "GF_SECURITY_ADMIN_PASSWORD"}]
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")  # pas de POSTGRES_PASSWORD
    clean_env = {k: v for k, v in os.environ.items() if k != "POSTGRES_PASSWORD"}
    result = subprocess.run(
        ["docker", "compose", "--env-file", str(env_file), "config", "--quiet"],
        check=False, cwd=stack.REPO_DIR, capture_output=True, text=True, env=clean_env, timeout=60,
    )
    print(f"code retour={result.returncode} ; message : {result.stderr.strip()[:120]}")
    assert result.returncode != 0 and "POSTGRES_PASSWORD" in result.stderr
