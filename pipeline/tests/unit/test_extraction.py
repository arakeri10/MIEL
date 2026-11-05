import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.extraction import extract_event, extract_events


class ExtractionTests(unittest.TestCase):
    def test_extracts_ip_command_credentials_url_and_hash(self):
        event = {
            "uuid": "event-1",
            "eventid": "cowrie.command.input",
            "session": "session-1",
            "src_ip": "203.0.113.10",
            "dst_ip": "192.0.2.1",
            "username": "root",
            "password": "secret",
            "input": "wget https://Example.com/payload",
            "message": "sha256=" + "A" * 64,
            "timestamp": "2026-11-05T10:00:00Z",
        }

        result = extract_event(event)

        self.assertEqual(result["event"]["event_uid"], "event-1")
        self.assertEqual(
            {(item["type"], item["normalized_value"]) for item in result["observables"]},
            {
                ("ip", "203.0.113.10"),
                ("ip", "192.0.2.1"),
                ("url", "https://example.com/payload"),
                ("sha256", "a" * 64),
            },
        )
        self.assertEqual(
            result["artifacts"],
            [
                {"type": "username", "value": "root"},
                {"type": "password_attempt", "value": "secret"},
                {"type": "command", "value": "wget https://Example.com/payload"},
            ],
        )

    def test_extract_events_deduplicates_stable_event_ids(self):
        event = {"uuid": "same-event", "eventid": "cowrie.login.failed"}

        self.assertEqual(len(extract_events([event, event])), 1)


if __name__ == "__main__":
    unittest.main()
