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


# ------------------------------------------------- flux Cowrie -> pipeline

def test_injected_cowrie_events_are_read_by_pipeline(shared):
    """Sans réseau : on écrit une session factice dans cowrie.json."""
    session, lines = stack.fake_session_lines()
    before = stack.pipeline_offset()
    since = _now()
    stack.inject_cowrie_events(lines)
    after, delay = stack.wait_offset_above(before)
    time.sleep(1)
    logs = stack.pipeline_logs_since(since)
    print(f"session {session} : offset {before} -> {after} octets en {delay:.2f} s")
    assert session in logs, "le pipeline n'a pas produit de payload pour la session injectée"
    shared["session"] = session


def test_invalid_line_does_not_break_pipeline():
    session, lines = stack.fake_session_lines()
    before = stack.pipeline_offset()
    since = _now()
    stack.inject_cowrie_events(["ceci n'est pas du JSON", '["pas", "un", "objet"]', *lines])
    stack.wait_offset_above(before)
    time.sleep(1)
    logs = stack.pipeline_logs_since(since)
    print(f"ligne invalide ignorée={'JSON invalide' in logs} ; session valide lue={session in logs}")
    assert session in logs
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


@pytest.mark.xfail(reason="adaptateur PostgreSQL du pipeline pas encore implémenté "
                          "(app/__main__.py affiche le payload sans l'écrire)", strict=False)
def test_pipeline_writes_sessions_to_postgres(shared):
    """Passera automatiquement quand le pipeline écrira dans la base."""
    session = shared.get("session")
    assert session, "dépend de test_injected_cowrie_events_are_read_by_pipeline"
    deadline = time.monotonic() + 15
    count = "0"
    while time.monotonic() < deadline:
        count = stack.scalar(f"SELECT count(*) FROM sessions WHERE session_id = '{session}';")
        if count != "0":
            break
        time.sleep(1)
    print(f"session {session} en base : {count} ligne(s)")
    assert count != "0"


# ------------------------------------------------------------- résilience

def test_pipeline_restart_resumes_from_saved_offset(shared):
    before = stack.pipeline_offset()
    since = _now()
    stack.compose("restart", "pipeline", timeout=120)
    stack.wait_healthy(("pipeline",), timeout=90)
    time.sleep(3)  # au moins un tour de boucle après le redémarrage
    logs = stack.pipeline_logs_since(since)
    after = stack.pipeline_offset()
    print(f"offset avant={before}, après={after} ; ancienne session relue={shared['session'] in logs}")
    assert after == before
    assert shared["session"] not in logs, "le pipeline a relu des événements déjà traités"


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
