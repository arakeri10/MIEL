"""EF-14 — Persistance du cache d'enrichissement PostgreSQL (base réelle).

Ignorés par défaut : exigent un PostgreSQL joignable avec les migrations
appliquées (postgres/init-roles.sh). Environnement de test (ex. podman
rootless sur un poste de travail, sans toucher la stack de production) :

    podman network create miel-ef14
    podman run -d --name miel-ef14-pg --network miel-ef14 \\
        -e POSTGRES_DB=miel -e POSTGRES_USER=miel_admin -e POSTGRES_PASSWORD=*** \\
        -e MIEL_APP_PASSWORD=*** -e MIEL_GRAFANA_PASSWORD=*** \\
        -v <repo>/postgres/init-roles.sh:/docker-entrypoint-initdb.d/init-roles.sh:ro \\
        -v <repo>/postgres/migrations:/miel/migrations:ro \\
        docker.io/library/postgres:17
    MIEL_CACHE_IT=1 \\
    MIEL_CACHE_PG_DSN=postgresql://miel_app:***@miel-ef14-pg:5432/miel \\
        python -m pytest tests/integration/test_cache_persistence.py -v

Options :
    MIEL_CACHE_IT     « 1 » pour exécuter ce module (sinon ignoré).
    MIEL_CACHE_PG_DSN DSN psycopg (défaut : postgresql://miel_app:***@127.0.0.1:5432/miel).

Ce qui est prouvé (EF-14 « TTL du cache d'enrichissement configurable »,
table enrichments de la migration 002) :
    1. une ligne écrite est relue depuis une nouvelle connexion ;
    2. le cache survit à un redémarrage de processus (le processus qui écrit
       se termine ; un autre relit) ;
    3. service complet après « redémarrage » : ré-enrichir le même observable
       coûte 0 appel API (cache_hit=True) ;
    4. le TTL est appliqué à la lecture et les lignes périmées sont gardées
       (migration 002 : « gardées et rafraîchies, jamais supprimées »).

Chaque test utilise une clé unique (uuid4) : la suite peut être rejouée
plusieurs fois sur la même base sans interférence.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest

from app.enrichment.enrichment import EnrichmentService, PostgresEnrichmentCache

pytestmark = pytest.mark.skipif(
    os.getenv("MIEL_CACHE_IT") != "1",
    reason="EF-14 avec PostgreSQL réel : définir MIEL_CACHE_IT=1 et MIEL_CACHE_PG_DSN",
)

DSN = os.getenv("MIEL_CACHE_PG_DSN", "postgresql://miel_app:***@127.0.0.1:5432/miel")
TTL = 3600
REPO_ROOT = str(Path(__file__).resolve().parents[2])

# Écrit un enrichissement via PostgresEnrichmentCache puis se termine :
# le processus suivant qui lit fait la preuve de la persistance.
_WRITER_SCRIPT = """
import sys
import psycopg
from app.enrichment.enrichment import PostgresEnrichmentCache

dsn, provider, observable_type, value = sys.argv[1:5]
result = {
    "observable_id": f"{observable_type}:{value}",
    "provider": provider,
    "status": "not_found",
    "requested_at": "2026-12-09T12:00:00+00:00",
    "data": {"marker": "ecrit-par-processus-A"},
    "cache_hit": False,
}
conn = psycopg.connect(dsn)
PostgresEnrichmentCache(conn, 3600).put((provider, observable_type, value), result)
conn.close()
print("processus A : enrichissement ecrit dans enrichments, processus termine")
"""


def _connect() -> psycopg.Connection:
    return psycopg.connect(DSN)


def _result(value: str, **extra) -> dict:
    """Résultat VirusTotal au format build_result(), prêt à être mis en cache."""
    return {
        "observable_id": f"sha256:{value}",
        "provider": "virustotal",
        "status": "not_found",
        "requested_at": datetime.now(UTC).isoformat(),
        "data": {"malicious": 0, "suspicious": 0, **extra},
        "error": None,
        "cache_hit": False,
    }


class _CountingProvider:
    """Faux fournisseur qui compte les appels (aucun réseau). Les 3 méthodes
    existent car _call_provider accède aux trois en construisant sa table
    de dispatch."""

    def __init__(self):
        self.calls = 0

    def _result(self, observable_id):
        self.calls += 1
        return {
            "observable_id": observable_id,
            "provider": "virustotal",
            "status": "enriched",
            "requested_at": datetime.now(UTC).isoformat(),
            "data": {"malicious": 0, "suspicious": 0, "marker": "api-factice"},
            "cache_hit": False,
        }

    def check_ip(self, observable_id, value):
        return self._result(observable_id)

    def check_url(self, observable_id, value):
        return self._result(observable_id)

    def check_sha256(self, observable_id, value):
        return self._result(observable_id)


# --------------------------------------------------------------- persistance

def test_cache_written_row_is_read_back_from_new_connection():
    value = uuid.uuid4().hex
    key = ("virustotal", "sha256", value)
    cache = PostgresEnrichmentCache(_connect(), TTL)

    assert cache.get(key) is None
    print("avant ecriture : cache miss (ligne absente)")

    cache.put(key, _result(value, marker="ecrit-par-test-1"))

    hit = PostgresEnrichmentCache(_connect(), TTL).get(key)  # nouvelle connexion
    assert hit is not None and hit["cache_hit"] is True
    assert hit["status"] == "not_found"
    assert hit["data"]["marker"] == "ecrit-par-test-1"
    print(f"relu depuis une nouvelle connexion : cache_hit=True, data={hit['data']}")


def test_cache_survives_process_restart():
    value = uuid.uuid4().hex
    env = dict(os.environ, PYTHONPATH=REPO_ROOT, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-c", _WRITER_SCRIPT, DSN, "virustotal", "sha256", value],
        capture_output=True, text=True, env=env, timeout=60, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    print(proc.stdout.strip())  # preuve : le processus A a écrit puis est mort

    # Le processus A n'existe plus : lire depuis celui-ci = « redémarrage ».
    hit = PostgresEnrichmentCache(_connect(), TTL).get(("virustotal", "sha256", value))
    assert hit is not None and hit["cache_hit"] is True
    assert hit["data"]["marker"] == "ecrit-par-processus-A"
    print(f"processus B (nouvelle connexion) : cache_hit=True, lu={hit['data']}")


def test_service_reenrich_uses_postgres_cache_after_restart():
    value = uuid.uuid4().hex
    observable = {"id": f"sha256:{value}", "type": "sha256", "normalized_value": value}

    # « Avant redémarrage » : premier enrichissement, fournisseur factice compté.
    fake_before = _CountingProvider()
    service_before = EnrichmentService(
        fake_before, fake_before, cache=PostgresEnrichmentCache(_connect(), TTL)
    )
    first = service_before.enrich([observable])
    assert first[0]["status"] == "enriched" and fake_before.calls == 1
    print(f"avant redemarrage : 1 appel fournisseur, statut={first[0]['status']}")

    # « Après redémarrage » : nouvelle connexion + nouveau cache + nouveau fournisseur.
    fake_after = _CountingProvider()
    service_after = EnrichmentService(
        fake_after, fake_after, cache=PostgresEnrichmentCache(_connect(), TTL)
    )
    second = service_after.enrich([observable])

    assert fake_after.calls == 0, "l'API ne doit pas être rappelée dans la fenêtre TTL"
    assert second[0]["cache_hit"] is True
    assert second[0]["data"] == first[0]["data"]
    print("apres redemarrage : 0 appel fournisseur, cache_hit=True, donnees identiques")


# ------------------------------------------------------------------------ TTL

def test_ttl_is_enforced_on_read_and_stale_rows_are_kept():
    value = uuid.uuid4().hex
    key = ("virustotal", "sha256", value)
    conn = _connect()
    cache = PostgresEnrichmentCache(conn, ttl_seconds=2)

    cache.put(key, _result(value, marker="ttl-test"))
    assert cache.get(key)["cache_hit"] is True
    print("TTL=2s : lecture dans la fenetre -> cache_hit=True")

    time.sleep(2.5)
    assert cache.get(key) is None
    print("TTL=2s : lecture apres expiration -> miss (ouvel appel API necessaire)")

    row = conn.execute(
        "SELECT count(*) FROM enrichments"
        " WHERE provider = %s AND type = %s AND normalized_value = %s",
        key,
    ).fetchone()
    assert row[0] == 1, "migration 002 : les lignes perimees sont gardees, jamais supprimees"
    print("ligne perimee toujours presente en base (conservation, migration 002)")
