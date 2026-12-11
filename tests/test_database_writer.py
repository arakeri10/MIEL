"""Adaptateur PostgreSQL : correspondances, idempotence, gestion des erreurs, offset.

Ces tests n'ont pas besoin de PostgreSQL : une fausse connexion enregistre les
requêtes. L'écriture réelle est vérifiée par tests/integration/test_stack.py.
"""

import contextlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import psycopg

import app.__main__ as pipeline
from app.database.writer import (
    map_event_type,
    normalize_sensor,
    strip_nul,
    write_payload,
)
from app.parsing.parsing import load_offset, save_offset


class FakeCursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConn:
    """Enregistre les requêtes ; INSERT INTO events renvoie event_rows[i] successivement."""

    def __init__(self, event_rows=None, fail_on=None):
        self.queries = []
        self.event_rows = list(event_rows or [])
        self.fail_on = fail_on or {}  # fragment SQL -> exception à lever
        self.transactions = 0

    @contextlib.contextmanager
    def transaction(self):
        self.transactions += 1
        yield

    def execute(self, sql, params=None):
        self.queries.append((sql, params))
        for fragment, exc in list(self.fail_on.items()):
            if fragment in sql:
                del self.fail_on[fragment]
                raise exc
        if "INSERT INTO events" in sql:
            return FakeCursor(self.event_rows.pop(0) if self.event_rows else (1,))
        return FakeCursor(None)

    def count(self, fragment):
        return sum(fragment in sql for sql, _ in self.queries)


def make_record(uid="uid-1", eventid="cowrie.login.failed", **raw_fields):
    raw = {"eventid": eventid, "session": "abc123", "src_ip": "198.51.100.7",
           "protocol": "ssh", "timestamp": "2026-12-08T10:00:00Z", **raw_fields}
    return {
        "session": {"session_id": "abc123", "src_ip": "198.51.100.7", "src_port": 40000,
                    "dst_port": 22, "sensor": "cowrie", "started_at": raw["timestamp"]},
        "event": {"event_uid": uid, "session_id": "abc123", "event_type": eventid,
                  "source_event_type": eventid, "occurred_at": raw["timestamp"],
                  "raw_event": raw},
        "observables": [{"type": "ip", "value": "198.51.100.7",
                         "normalized_value": "198.51.100.7"}],
        "artifacts": [{"type": "username", "value": "root"},
                      {"type": "password_attempt", "value": "123456"}],
        "enrichments": [],
        "qualifications": [],
    }


class MappingTests(unittest.TestCase):
    def test_known_cowrie_event_types_are_mapped(self):
        self.assertEqual(map_event_type("cowrie.login.failed"), "login_failed")
        self.assertEqual(map_event_type("cowrie.session.file_download.failed"),
                         "file_download_failed")
        self.assertEqual(map_event_type("cowrie.direct-tcpip.request"), "direct_tcpip_request")

    def test_unknown_event_type_becomes_other(self):
        self.assertEqual(map_event_type("cowrie.log.closed"), "other")

    def test_sensor_is_made_compatible_with_database_constraint(self):
        self.assertEqual(normalize_sensor("cowrie"), "cowrie")
        self.assertEqual(normalize_sensor("Honeypot.Pi5"), "honeypot-pi5")
        self.assertEqual(normalize_sensor("5pi"), "cowrie-5pi")
        self.assertEqual(normalize_sensor(None), "cowrie")
        self.assertEqual(normalize_sensor("..."), "cowrie")

    def test_nul_characters_are_removed_everywhere(self):
        self.assertEqual(strip_nul({"a\x00": ["x\x00y", 3]}), {"a": ["xy", 3]})


class WritePayloadTests(unittest.TestCase):
    def test_record_is_written_to_all_tables_in_one_transaction(self):
        conn = FakeConn()
        stats = write_payload(conn, {"records": [make_record()]})
        self.assertEqual((stats.inserted, stats.duplicates, stats.rejected), (1, 0, 0))
        self.assertEqual(conn.count("INSERT INTO sessions"), 1)
        self.assertEqual(conn.count("INSERT INTO events"), 1)
        self.assertEqual(conn.count("link_observable"), 1)
        self.assertEqual(conn.count("INSERT INTO behavioral_artifacts"), 2)
        self.assertEqual(conn.transactions, 2)  # lot + savepoint du record

    def test_qualifications_are_written_with_their_rule_and_evidence(self):
        record = make_record()
        record["qualifications"] = [{
            "observable": "198.51.100.7", "observable_type": "ip",
            "classification": "malicious", "rule_id": "R-IOC-01", "rule_version": "1.0",
            "reason": "malicious threshold reached",
            "evidence": {"abuseipdb_score": 90, "virustotal_malicious": 0, "sources": ["abuseipdb"]},
            "qualified_at": "2026-12-09T10:00:00Z",
        }]
        conn = FakeConn()
        write_payload(conn, {"records": [record]})
        sql, params = next(q for q in conn.queries if "INSERT INTO qualifications" in q[0])
        self.assertEqual(params[:6], ("ip", "198.51.100.7", "R-IOC-01", "1.0", "malicious",
                                      "malicious threshold reached"))
        self.assertEqual(params[6].obj["abuseipdb_score"], 90)
        # un 'unknown' ne doit pas écraser un malicious/suspicious déjà enregistré
        self.assertIn("EXCLUDED.classification <> 'unknown'", sql)

    def test_already_stored_event_does_not_rewrite_qualifications(self):
        record = make_record()
        record["qualifications"] = [{
            "observable": "198.51.100.7", "observable_type": "ip", "classification": "unknown",
            "rule_id": "R-IOC-01", "rule_version": "1.0", "reason": "r", "evidence": {},
            "qualified_at": "2026-12-09T10:00:00Z",
        }]
        conn = FakeConn(event_rows=[None])
        write_payload(conn, {"records": [record]})
        self.assertEqual(conn.count("INSERT INTO qualifications"), 0)

    def test_event_type_is_mapped_and_raw_event_kept(self):
        conn = FakeConn()
        write_payload(conn, {"records": [make_record()]})
        params = next(p for sql, p in conn.queries if "INSERT INTO events" in sql)
        self.assertEqual(params[3], "login_failed")
        self.assertEqual(params[4], "cowrie.login.failed")
        self.assertEqual(params[6].obj["eventid"], "cowrie.login.failed")

    def test_already_stored_event_is_counted_as_duplicate_and_not_relinked(self):
        conn = FakeConn(event_rows=[None])
        stats = write_payload(conn, {"records": [make_record()]})
        self.assertEqual((stats.inserted, stats.duplicates), (0, 1))
        self.assertEqual(conn.count("link_observable"), 0)
        self.assertEqual(conn.count("INSERT INTO behavioral_artifacts"), 0)

    def test_session_closed_sets_ended_at(self):
        conn = FakeConn()
        write_payload(conn, {"records": [make_record(eventid="cowrie.session.closed")]})
        self.assertEqual(conn.count("SET ended_at"), 1)

    def test_rejected_record_does_not_block_the_rest_of_the_batch(self):
        conn = FakeConn(fail_on={"INSERT INTO sessions": psycopg.IntegrityError("check")})
        stats = write_payload(conn, {"records": [make_record("a"), make_record("b")]})
        self.assertEqual((stats.inserted, stats.rejected), (1, 1))

    def test_record_without_src_ip_is_rejected(self):
        record = make_record()
        record["session"]["src_ip"] = None
        stats = write_payload(FakeConn(), {"records": [record]})
        self.assertEqual(stats.rejected, 1)

    def test_connection_loss_aborts_the_whole_batch(self):
        conn = FakeConn(fail_on={"INSERT INTO events": psycopg.OperationalError("lost")})
        with self.assertRaises(psycopg.OperationalError):
            write_payload(conn, {"records": [make_record()]})


class OffsetAfterWriteTests(unittest.TestCase):
    """L'offset ne doit avancer qu'une fois le lot écrit en base."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        self.log_path = directory / "cowrie.json"
        self.offset_path = directory / ".offset"
        self.log_path.write_text(
            '{"eventid":"cowrie.session.connect","session":"s1","src_ip":"198.51.100.7",'
            '"timestamp":"2026-12-08T10:00:00Z"}\n',
            encoding="utf-8",
        )
        save_offset(0, self.offset_path, announce=False)
        self.service = mock.Mock()
        self.db = mock.Mock()
        self.db.ensure.return_value = FakeConn()
        def fake_enrich(records, _service):  # pas d'appel aux API CTI
            for record in records:
                record.update(enrichments=[], qualifications=[])

        patcher = mock.patch.object(pipeline, "enrich_records", side_effect=fake_enrich)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_offset_advances_after_successful_write(self):
        pipeline.process_once(self.log_path, self.offset_path, self.service, self.db)
        self.assertEqual(load_offset(self.offset_path), self.log_path.stat().st_size)

    def test_offset_does_not_advance_when_write_fails(self):
        with mock.patch.object(pipeline, "write_payload",
                               side_effect=psycopg.OperationalError("down")):
            pipeline.process_once(self.log_path, self.offset_path, self.service, self.db)
        self.assertEqual(load_offset(self.offset_path), 0)

    def test_nothing_is_read_when_database_is_unreachable(self):
        self.db.ensure.return_value = None
        self.assertEqual(
            pipeline.process_once(self.log_path, self.offset_path, self.service, self.db), 0
        )
        self.assertEqual(load_offset(self.offset_path), 0)


if __name__ == "__main__":
    unittest.main()
