import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from miel.ingestion.reader import load_offset, read_new_events, save_offset


def write_log(path: Path, *lines):
    path.write_bytes(b"".join(line if isinstance(line, bytes) else line.encode() for line in lines))


class ReaderTests(unittest.TestCase):
    def test_load_offset_returns_zero_for_missing_or_invalid_file(self):
        with tempfile.TemporaryDirectory() as directory:
            offset_path = Path(directory) / ".offset"

            self.assertEqual(load_offset(offset_path), 0)

            offset_path.write_text("not-an-integer")
            self.assertEqual(load_offset(offset_path), 0)

    def test_save_and_load_offset_clamp_negative_values(self):
        with tempfile.TemporaryDirectory() as directory:
            offset_path = Path(directory) / ".offset"

            save_offset(-10, offset_path)

            self.assertEqual(offset_path.read_text(), "-10")
            self.assertEqual(load_offset(offset_path), 0)

    def test_read_new_events_reads_dicts_and_saves_byte_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "cowrie.log"
            offset_path = Path(directory) / ".offset"
            first_event = {"eventid": "cowrie.login.failed", "username": "root"}
            second_event = {"eventid": "cowrie.login.success", "username": "admin"}
            write_log(
                log_path,
                json.dumps(first_event) + "\n",
                json.dumps(second_event) + "\n",
            )

            self.assertEqual(
                read_new_events(log_path, offset_path),
                [first_event, second_event],
            )
            self.assertEqual(int(offset_path.read_text()), log_path.stat().st_size)
            self.assertEqual(read_new_events(log_path, offset_path), [])

    def test_read_new_events_ignores_invalid_json_and_non_dict_values(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "cowrie.log"
            offset_path = Path(directory) / ".offset"
            valid_event = {"eventid": "cowrie.command.input", "input": "exit"}
            write_log(
                log_path,
                "{invalid json}\n",
                "[1, 2, 3]\n",
                json.dumps(valid_event) + "\n",
            )

            self.assertEqual(read_new_events(log_path, offset_path), [valid_event])
            self.assertEqual(int(offset_path.read_text()), log_path.stat().st_size)

    def test_read_new_events_keeps_incomplete_line_for_next_read(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "cowrie.log"
            offset_path = Path(directory) / ".offset"
            first_event = {"eventid": "cowrie.login.success"}
            second_event = {"eventid": "cowrie.command.input"}
            first_line = (json.dumps(first_event) + "\n").encode()
            incomplete_line = json.dumps(second_event).encode()
            write_log(log_path, first_line, incomplete_line)

            self.assertEqual(read_new_events(log_path, offset_path), [first_event])
            self.assertEqual(int(offset_path.read_text()), len(first_line))

            with log_path.open("ab") as log_file:
                log_file.write(b"\n")

            self.assertEqual(read_new_events(log_path, offset_path), [second_event])
            self.assertEqual(int(offset_path.read_text()), log_path.stat().st_size)

    def test_read_new_events_resets_offset_when_log_is_truncated(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "cowrie.log"
            offset_path = Path(directory) / ".offset"
            old_event = {"eventid": "cowrie.old", "message": "long event"}
            new_event = {"eventid": "new"}
            write_log(log_path, json.dumps(old_event) + "\n")
            read_new_events(log_path, offset_path)

            write_log(log_path, json.dumps(new_event) + "\n")

            self.assertEqual(read_new_events(log_path, offset_path), [new_event])


if __name__ == "__main__":
    unittest.main()
