"""Outils communs pour piloter la stack Docker Compose MIEL.

Utilisé par les tests d'intégration (test_stack.py) et par le script de mesures
(measure.py). Tout passe par la CLI ``docker compose`` lancée depuis la racine
du dépôt, exactement comme un humain le ferait.

Projet Compose : ``MIEL_COMPOSE_PROJECT`` (défaut ``miel-it``), pour ne jamais
toucher à la stack ``miel`` ni à ses volumes sur un poste de développement.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

from dotenv import dotenv_values

REPO_DIR = Path(__file__).resolve().parents[2]
PROJECT = os.getenv("MIEL_COMPOSE_PROJECT", "miel-it")
SERVICES = ("cowrie", "pipeline", "postgres", "grafana")

# IP réservée à la documentation (RFC 5737) : jamais une vraie machine.
INJECTED_SRC_IP = "198.51.100.77"


def settings() -> dict[str, str]:
    """Variables vues par Compose : .env, surchargées par l'environnement."""
    values = {k: v or "" for k, v in dotenv_values(REPO_DIR / ".env").items()}
    values.update(os.environ)
    return values


def compose(*args: str, check: bool = True, timeout: float = 300,
            env: dict[str, str] | None = None,
            input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    """Lance ``docker compose -p <projet> <args>`` et renvoie le résultat."""
    return subprocess.run(
        ["docker", "compose", "-p", PROJECT, *args],
        cwd=REPO_DIR, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=check, env=env, input=input_text,
    )


def docker(*args: str, check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    """Lance une commande ``docker`` brute."""
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=check,
    )


# --------------------------------------------------------------------------- état

def container_name(service: str) -> str:
    return f"{PROJECT}-{service}-1"


def health(service: str) -> str:
    """Renvoie ``healthy``, ``starting``, ``unhealthy``, ``exited``... ou ``absent``."""
    result = docker("inspect", container_name(service), "--format",
                    "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                    check=False)
    if result.returncode != 0:
        return "absent"
    status, _, health_status = result.stdout.strip().partition(" ")
    return health_status if status == "running" and health_status else status


def restart_count(service: str) -> int:
    result = docker("inspect", container_name(service), "--format", "{{.RestartCount}}")
    return int(result.stdout.strip())


def wait_healthy(services: tuple[str, ...] = SERVICES, timeout: float = 180,
                 poll: float = 0.5) -> dict[str, float]:
    """Attend que chaque service soit sain ; renvoie le délai (s) par service."""
    start = time.monotonic()
    reached: dict[str, float] = {}
    while time.monotonic() - start < timeout:
        for service in services:
            if service not in reached and health(service) == "healthy":
                reached[service] = round(time.monotonic() - start, 2)
        if len(reached) == len(services):
            return reached
        time.sleep(poll)
    missing = {s: health(s) for s in services if s not in reached}
    raise TimeoutError(f"services non sains après {timeout} s : {missing}")


# Arrêt brutal du processus principal (PID 1), envoyé DEPUIS le conteneur.
# On n'utilise pas "docker kill" : Docker le considère comme un arrêt manuel et
# n'applique alors pas la politique "restart: unless-stopped". Ici, Docker voit
# un processus qui meurt tout seul, comme lors d'un vrai plantage.
_CRASH_COMMANDS = {
    "pipeline": ["sh", "-c", "kill -INT 1"],
    "postgres": ["sh", "-c", "kill -QUIT 1"],  # SIGQUIT = arrêt immédiat, sans checkpoint
    "grafana": ["sh", "-c", "kill -TERM 1"],
    "cowrie": ["/cowrie/cowrie-env/bin/python3", "-c",
               "import os, signal; os.kill(1, signal.SIGTERM)"],
}


def crash(service: str) -> None:
    """Fait tomber le processus principal d'un service (simulation de panne)."""
    compose("exec", "-T", service, *_CRASH_COMMANDS[service], check=False, timeout=30)


def wait_recovered(service: str, restarts_before: int, timeout: float = 120,
                   poll: float = 0.25) -> float:
    """Attend que le service ait redémarré ET soit de nouveau sain ; renvoie le délai (s)."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if restart_count(service) > restarts_before and health(service) == "healthy":
            return time.monotonic() - start
        time.sleep(poll)
    raise TimeoutError(f"{service} non rétabli après {timeout} s (état : {health(service)})")


def up(build: bool = False, timeout: float = 240) -> None:
    args = ["up", "-d", "--wait", "--wait-timeout", str(int(timeout))]
    if build:
        args.append("--build")
    compose(*args, timeout=timeout + 120)


def down(volumes: bool = False) -> None:
    compose("down", *(["-v"] if volumes else []), timeout=180)


# --------------------------------------------------------------------- PostgreSQL

def psql(sql: str, user: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Exécute du SQL dans le conteneur postgres (sortie brute, sans en-têtes).

    ``user=None`` : compte admin ($POSTGRES_USER). Connexion par socket local,
    donc sans mot de passe (comportement par défaut de l'image postgres).
    """
    role = '"$POSTGRES_USER"' if user is None else user
    return compose(
        "exec", "-T", "postgres", "sh", "-c",
        f'psql -v ON_ERROR_STOP=1 --no-psqlrc -tA -U {role} -d "$POSTGRES_DB"',
        input_text=sql, check=check, timeout=60,
    )


def scalar(sql: str, user: str | None = None) -> str:
    return psql(sql, user=user).stdout.strip()


# ----------------------------------------------------------------------- pipeline

def pipeline_offset() -> int:
    """Offset de lecture du pipeline (octets lus dans cowrie.json), 0 si absent."""
    result = compose("exec", "-T", "pipeline", "cat", "/app/state/.offset",
                     check=False, timeout=30)
    try:
        return int(result.stdout.strip())
    except ValueError:
        return 0


def wait_offset_above(previous: int, timeout: float = 30, poll: float = 0.2) -> tuple[int, float]:
    """Attend que le pipeline ait lu au-delà de ``previous`` ; renvoie (offset, délai s)."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        current = pipeline_offset()
        if current > previous:
            return current, time.monotonic() - start
        time.sleep(poll)
    raise TimeoutError(f"offset du pipeline bloqué à {previous} après {timeout} s")


def pipeline_logs_since(since: str) -> str:
    return compose("logs", "--no-log-prefix", "--since", since, "pipeline", timeout=60).stdout


# ------------------------------------------------------------ événements Cowrie

def _cowrie_event(session: str, eventid: str, when: datetime, **fields: object) -> dict:
    return {
        "eventid": eventid, "session": session, "protocol": "ssh",
        "src_ip": INJECTED_SRC_IP, "src_port": 40000, "dst_ip": "172.18.0.2",
        "dst_port": 2222, "sensor": "miel-integration-test",
        "timestamp": when.isoformat().replace("+00:00", "Z"),
        "message": f"injected by tests/integration ({eventid})", **fields,
    }


def fake_session_lines() -> tuple[str, list[str]]:
    """Une petite session d'attaque factice et unique (identifiant + horodatage)."""
    session = uuid.uuid4().hex[:12]
    now = datetime.now(UTC)
    events = [
        _cowrie_event(session, "cowrie.session.connect", now),
        _cowrie_event(session, "cowrie.login.failed", now, username="root", password="miel-it"),
        _cowrie_event(session, "cowrie.command.input", now, input="uname -a"),
        _cowrie_event(session, "cowrie.session.closed", now, duration_ms=10),
    ]
    return session, [json.dumps(e, separators=(",", ":")) for e in events]


def inject_cowrie_events(lines: list[str]) -> None:
    """Ajoute des lignes JSON à cowrie.json, SANS aucune connexion réseau.

    Un conteneur jetable (image du pipeline, sans réseau) monte le volume des
    logs Cowrie en écriture, avec l'UID de Cowrie (999), et ajoute les lignes en
    fin de fichier, comme le ferait Cowrie lui-même.
    """
    subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "-u", "999:999",
         "-v", f"{PROJECT}_cowrie-logs:/inject", "--entrypoint", "sh",
         f"{PROJECT}-pipeline", "-c", "cat >> /inject/cowrie.json"],
        input="".join(line + "\n" for line in lines), text=True,
        capture_output=True, check=True, timeout=120,
    )


def ssh_probe() -> float:
    """Ouvre une VRAIE connexion SSH vers le Cowrie local (127.0.0.1 uniquement).

    Envoie seulement une bannière client puis ferme : ni login, ni commande.
    Renvoie l'instant (time.monotonic) de la connexion.
    """
    port = int(settings().get("COWRIE_SSH_PORT") or 2222)
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.recv(256)  # bannière du faux serveur SSH
        sock.sendall(b"SSH-2.0-MIEL_integration_test\r\n")
        time.sleep(0.5)
    return start


# ------------------------------------------------------------------------ Grafana

def grafana_api(path: str) -> tuple[int, dict | list | None]:
    """GET sur l'API Grafana locale avec le compte admin du .env."""
    env = settings()
    port = env.get("GRAFANA_PORT") or "3000"
    user = env.get("GF_SECURITY_ADMIN_USER") or "admin"
    password = env.get("GF_SECURITY_ADMIN_PASSWORD", "")
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", headers={"Authorization": f"Basic {token}"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, None
