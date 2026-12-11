"""Rapport journalier : bornes de journée, archivage horodaté, configuration et CLI."""

from contextlib import nullcontext
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from test_reporting_render import sample_data

from app.reporting import __main__ as cli
from app.reporting import config as config_mod
from app.reporting import generator
from app.reporting.generator import (
    ReportResult,
    day_bounds,
    generate_report,
    report_filename,
)

TZ = ZoneInfo("Europe/Paris")


def test_day_bounds_follow_local_midnight_and_dst():
    start, end = day_bounds(date(2026, 12, 9), TZ)
    assert start.isoformat() == "2026-12-09T00:00:00+01:00"
    assert end - start == timedelta(hours=24)
    start, end = day_bounds(date(2026, 3, 29), TZ)  # passage à l'heure d'été
    assert end.timestamp() - start.timestamp() == 23 * 3600


def test_filename_is_timestamped():
    name = report_filename(date(2026, 12, 9), datetime(2026, 12, 10, 6, 0, 3, tzinfo=TZ))
    assert name == "rapport-journalier_2026-12-09_20261210T060003.md"


def test_generate_writes_archive_without_overwriting(tmp_path, monkeypatch):
    calls = []

    def fake_collect(conn, start, end, previous_start, top_n):
        calls.append((start, end, previous_start, top_n))
        return sample_data()

    monkeypatch.setattr(generator.queries, "collect", fake_collect)
    first = generate_report(None, date(2026, 12, 9), tmp_path / "reports", TZ,
                            now=datetime(2026, 12, 10, 6, 0, tzinfo=TZ))
    second = generate_report(None, date(2026, 12, 9), tmp_path / "reports", TZ,
                             now=datetime(2026, 12, 10, 9, 30, tzinfo=TZ))
    assert first.path != second.path and first.path.exists() and second.path.exists()
    assert sorted(p.name for p in (tmp_path / "reports").iterdir()) == [first.path.name, second.path.name]
    start, end, previous_start, top_n = calls[0]
    assert (end - start, start - previous_start, top_n) == (timedelta(days=1), timedelta(days=1), 10)
    assert "## 6. Évolution par rapport à la veille" in first.path.read_text(encoding="utf-8")
    print(f"archives : {first.path.name}, {second.path.name}")


def test_config_env_overrides_dotenv_and_hides_password(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("MIEL_APP_PASSWORD=secret-du-fichier\nPOSTGRES_DB=miel\n", encoding="utf-8")
    cfg = config_mod.load_config({"MIEL_REPORT_DB_HOST": "10.0.0.5", "MIEL_REPORT_TOP": "5"}, env_file)
    assert (cfg.db_host, cfg.db_user, cfg.top_n, cfg.timezone) == ("10.0.0.5", "miel_app", 5, "Europe/Paris")
    assert cfg.db_password == "secret-du-fichier"
    assert "secret" not in repr(cfg)


def test_config_resolves_container_ip_when_host_absent(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(config_mod, "resolve_container_ip", lambda c: seen.append(c) or "172.20.0.2")
    cfg = config_mod.load_config({}, tmp_path / "absent.env")
    assert cfg.db_host == "172.20.0.2" and seen == ["miel-postgres-1"]


def test_cli_defaults_to_yesterday_and_reports_success(tmp_path, monkeypatch):
    cfg = config_mod.load_config({"MIEL_REPORT_DB_HOST": "x", "MIEL_REPORT_DIR": str(tmp_path)},
                                 tmp_path / "absent.env")
    captured = {}

    def fake_generate(conn, day, output_dir, tz, top_n):
        captured.update(day=day, output_dir=output_dir)
        return ReportResult(Path(output_dir) / "r.md", 0.1)

    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    monkeypatch.setattr(cli, "connect_readonly", lambda c: nullcontext())
    monkeypatch.setattr(cli, "generate_report", fake_generate)
    assert cli.main([]) == 0
    assert captured["day"] == datetime.now(TZ).date() - timedelta(days=1)
    assert cli.main(["--date", "2026-11-16"]) == 0
    assert captured["day"] == date(2026, 11, 16) and captured["output_dir"] == tmp_path


def test_cli_returns_1_when_database_unreachable(monkeypatch):
    def boom():
        raise OSError("base injoignable")

    monkeypatch.setattr(cli, "load_config", boom)
    assert cli.main(["--date", "2026-12-09"]) == 1


def test_cli_rejects_invalid_date():
    with pytest.raises(SystemExit) as exc:
        cli.parse_args(["--date", "09/12/2026"])
    assert exc.value.code == 2
