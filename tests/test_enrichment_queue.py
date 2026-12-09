"""File d'attente des enrichissements CTI non aboutis (migration 004, ENF-11).

Ces tests n'ont pas besoin de PostgreSQL : une fausse connexion enregistre les
requêtes, comme dans test_database_writer.py. Le rejeu réel est vérifié sur la
stack par les journaux du pipeline (tests/integration/test_stack.py pour la
stack complète).
"""

import contextlib
from datetime import UTC, datetime
from unittest.mock import Mock

from app.enrichment.enrichment import (
    EnrichmentService,
    InMemoryEnrichmentCache,
    PostgresEnrichmentCache,
    RateLimiter,
)

HASH = "a" * 64
MOMENT = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def vt_result(status: str, data: dict | None = None, error: str | None = None) -> dict:
    """Résultat VirusTotal au format build_result()."""
    return {
        "observable_id": f"sha256:{HASH}",
        "provider": "virustotal",
        "status": status,
        "requested_at": "2026-12-09T12:00:00Z",
        "completed_at": "2026-12-09T12:00:01Z",
        "data": data or {},
        "error": error,
        "cache_hit": False,
    }


class FakeCursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeConn:
    """Fausse connexion : enregistre les requêtes et simule enrichment_queue.

    - SELECT ... FROM enrichment_queue -> renvoie queue_rows (fetchall)
    - SELECT ... FROM enrichments      -> renvoie enrichment_row (fetchone) ;
      un INSERT INTO enrichments la remplit (comme après un cache.put réussi)
    """

    def __init__(self, queue_rows=(), enrichment_row=None):
        self.queries = []
        self.queue_rows = list(queue_rows)
        self.enrichment_row = enrichment_row
        self.transactions = 0

    @contextlib.contextmanager
    def transaction(self):
        self.transactions += 1
        yield

    def execute(self, sql, params=None):
        self.queries.append((sql, params))
        if "INSERT INTO enrichments" in sql:
            # Le cache vient d'enregistrer un résultat : la lecture suivante le voit.
            self.enrichment_row = ("enriched", {"malicious": 5}, MOMENT, MOMENT)
        if "FROM enrichment_queue" in sql:
            return FakeCursor(rows=self.queue_rows)
        if "FROM enrichments" in sql:
            return FakeCursor(row=self.enrichment_row)
        return FakeCursor()

    def count(self, fragment: str) -> int:
        return sum(fragment in sql for sql, _ in self.queries)

    def params_of(self, fragment: str):
        return next(params for sql, params in self.queries if fragment in sql)


def test_quota_reached_is_tracked_in_queue():
    conn = FakeConn()
    virustotal = Mock()
    service = EnrichmentService(
        Mock(),
        virustotal,
        cache=PostgresEnrichmentCache(conn),
        rate_limiter=RateLimiter({"virustotal": (0, 60)}),
    )

    results = service.enrich(
        [{"id": f"sha256:{HASH}", "type": "sha256", "normalized_value": HASH}]
    )

    assert results[0]["status"] == "quota_reached"
    assert virustotal.check_sha256.call_count == 0  # quota=0 -> aucun appel API
    assert conn.count("INSERT INTO enrichment_queue") == 1
    params = conn.params_of("INSERT INTO enrichment_queue")
    assert params[:3] == ("virustotal", "sha256", HASH)
    assert params[3] == "rate_limit"


def test_api_error_is_tracked_in_queue():
    conn = FakeConn()
    virustotal = Mock()
    virustotal.check_sha256.return_value = vt_result("error", error="timeout")
    service = EnrichmentService(Mock(), virustotal, cache=PostgresEnrichmentCache(conn))

    results = service.enrich(
        [{"id": f"sha256:{HASH}", "type": "sha256", "normalized_value": HASH}]
    )

    assert results[0]["status"] == "error"
    assert conn.count("INSERT INTO enrichment_queue") == 1
    assert conn.params_of("INSERT INTO enrichment_queue")[3] == "timeout"


def test_enriched_result_is_not_queued():
    conn = FakeConn()
    virustotal = Mock()
    virustotal.check_sha256.return_value = vt_result("enriched", data={"malicious": 0})
    service = EnrichmentService(Mock(), virustotal, cache=PostgresEnrichmentCache(conn))

    results = service.enrich(
        [{"id": f"sha256:{HASH}", "type": "sha256", "normalized_value": HASH}]
    )

    assert results[0]["status"] == "enriched"
    assert conn.count("INSERT INTO enrichments") == 1
    assert conn.count("INSERT INTO enrichment_queue") == 0


def test_process_queue_success_drains_row_and_requalifies():
    conn = FakeConn(queue_rows=[("virustotal", "sha256", HASH)])
    virustotal = Mock()
    virustotal.check_sha256.return_value = vt_result("enriched", data={"malicious": 5})
    service = EnrichmentService(Mock(), virustotal, cache=PostgresEnrichmentCache(conn))

    stats = service.process_queue()

    assert stats == {"processed": 1, "succeeded": 1, "pending": 0}
    assert conn.count("DELETE FROM enrichment_queue") == 1
    assert conn.count("INSERT INTO qualifications") == 1
    qualification = conn.params_of("INSERT INTO qualifications")
    assert qualification[0] == "sha256"
    assert qualification[1] == HASH
    assert qualification[4] == "malicious"  # VirusTotal=5 >= seuil malicious (3)
    assert virustotal.check_sha256.call_count == 1


def test_process_queue_keeps_row_when_quota_still_reached():
    conn = FakeConn(queue_rows=[("virustotal", "sha256", HASH)])
    virustotal = Mock()
    service = EnrichmentService(
        Mock(),
        virustotal,
        cache=PostgresEnrichmentCache(conn),
        rate_limiter=RateLimiter({"virustotal": (0, 60)}),
    )

    stats = service.process_queue()

    assert stats == {"processed": 1, "succeeded": 0, "pending": 1}
    assert conn.count("DELETE FROM enrichment_queue") == 0
    assert conn.count("INSERT INTO enrichment_queue") == 1  # upsert : attempts + 1


def test_process_queue_without_database_is_noop():
    service = EnrichmentService(Mock(), Mock())  # cache en mémoire : pas de file
    assert service.process_queue() == {"processed": 0, "succeeded": 0, "pending": 0}
