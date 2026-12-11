"""Rapport journalier : mise en forme Markdown des six sections (EF-09), sans base."""

from datetime import date, datetime
from zoneinfo import ZoneInfo

from app.reporting.generator import day_bounds
from app.reporting.render import SECTION_TITLES, delta, render_report

TZ = ZoneInfo("Europe/Paris")
DAY = date(2026, 12, 9)
START, END = day_bounds(DAY, TZ)
NOW = datetime(2026, 12, 10, 6, 0, tzinfo=TZ)


def metrics(**overrides):
    base = {"sessions": 0, "source_ips": 0, "events": 0, "login_success": 0,
            "login_failed": 0, "commands": 0, "new_observables": 0, "new_iocs": 0}
    return base | overrides


def sample_data(**overrides):
    seen = datetime(2026, 12, 9, 10, 0, tzinfo=TZ)
    data = {
        "snapshot_at": NOW,
        "last_event_before_end": seen,
        "current": metrics(sessions=108, source_ips=25, events=534, login_success=29,
                           login_failed=4, commands=110, new_observables=12, new_iocs=2),
        "previous": metrics(sessions=54, source_ips=5, events=267, login_success=6,
                            login_failed=1, commands=60, new_observables=4, new_iocs=0),
        "events_by_type": {"command_input": 110, "session_connect": 107},
        "sessions_by_protocol": {"ssh": 100, "telnet": 8},
        "new_observables_by_type": {"ip": 10, "sha256": 2},
        "active_observables_by_type": {"ip": 25, "sha256": 3},
        "new_iocs": [
            {"type": "ip", "value": "203.0.113.10", "classification": "malicious",
             "rule_id": "R-IOC-01", "rule_version": "1.0", "reason": "malicious threshold reached",
             "evidence": {"sources": ["abuseipdb", "virustotal"], "abuseipdb_score": 100},
             "first_seen": seen, "occurrences": 40},
            {"type": "url", "value": "http://example.com/a|b", "classification": "suspicious",
             "rule_id": "R-IOC-01", "rule_version": "1.0", "reason": "suspicious threshold reached",
             "evidence": {"virustotal_malicious": 1}, "first_seen": seen, "occurrences": 1},
        ],
        "top_attackers": [
            {"ip": "203.0.113.10", "sessions": 40, "events": 200, "login_success": 10,
             "login_failed": 2, "commands": 50, "abuse_score": 100, "country": "SG",
             "classification": "malicious"},
            {"ip": "198.51.100.7", "sessions": 3, "events": 9, "login_success": 0,
             "login_failed": 3, "commands": 0, "abuse_score": None, "country": None,
             "classification": None},
        ],
        "download_events": {"file_download": 1},
        "top_usernames": [{"username": "root", "attempts": 31, "successes": 27}],
        "top_passwords": [{"masked": "1****6", "attempts": 6}],
        "top_commands": [{"command": "uname -a | grep `id`", "n": 12, "source_ips": 3}],
        "api_results": {"abuseipdb": 31, "virustotal": 52},
        "files": [
            {"type": "sha256", "value": "a" * 64, "first_seen": seen, "events": 1,
             "origin": "cowrie.session.file_download", "vt_status": "enriched",
             "vt_malicious": 30, "vt_suspicious": 1, "classification": "malicious"},
            {"type": "sha256", "value": "b" * 64, "first_seen": seen, "events": 2,
             "origin": "cowrie.log.closed", "vt_status": "not_found",
             "vt_malicious": None, "vt_suspicious": None, "classification": "unknown"},
        ],
        "queue": [{"provider": "virustotal", "type": "ip", "last_status": "quota_reached",
                   "pending": 3, "oldest": seen, "max_attempts": 2, "older_than_24h": 0}],
        "coverage": [
            {"type": "ip", "expected": 50, "final": 47, "pending_recent": 3, "pending_old": 0, "missing": 0},
            {"type": "sha256", "expected": 3, "final": 3, "pending_recent": 0, "pending_old": 0, "missing": 0},
        ],
    }
    return data | overrides


def render(data):
    return render_report(data, DAY, START, END, TZ, NOW, 0.42)


def test_report_contains_the_six_sections_in_order():
    text = render(sample_data())
    positions = [text.index(f"## {title}") for title in SECTION_TITLES]
    assert len(SECTION_TITLES) == 6
    assert positions == sorted(positions)
    assert text.startswith("# Rapport journalier MIEL — 2026-12-09")
    print("titres : " + " / ".join(SECTION_TITLES))


def test_header_gives_period_generation_time_and_duration():
    text = render(sample_data())
    assert "2026-12-09 00:00:00 → 2026-12-10 00:00:00 (Europe/Paris)" in text
    assert "Généré le : 2026-12-10 06:00:00" in text
    assert "0.42 s (cible < 60 s" in text


def test_iocs_show_rule_and_evidence_and_escape_pipes():
    text = render(sample_data())
    assert "R-IOC-01 v1.0" in text
    assert "abuseipdb_score=100, sources=abuseipdb+virustotal" in text
    assert "`http://example.com/a\\|b`" in text  # un | dans une URL ne casse pas le tableau
    assert "malicious : 1, suspicious : 1" in text


def test_malware_section_counts_virustotal_detections():
    text = render(sample_data())
    assert "dont **1 détectée(s) malveillante(s) par VirusTotal**" in text
    assert "file_download=1" in text


def test_queue_and_coverage_rate():
    text = render(sample_data())
    assert "quota_reached" in text
    assert "53/53 = 100.0 %" in text


def test_empty_queue_and_empty_day_are_explicit():
    data = sample_data(current=metrics(), queue=[], coverage=[], new_iocs=[], top_attackers=[],
                       files=[], download_events={}, events_by_type={}, sessions_by_protocol={},
                       new_observables_by_type={}, active_observables_by_type={},
                       top_usernames=[], top_passwords=[], top_commands=[], api_results={})
    text = render(data)
    assert "Aucun événement collecté sur cette période" in text
    assert "File d'enrichissement vide" in text
    assert "_Aucun nouvel IoC._" in text and "_Aucun attaquant._" in text


def test_evolution_versus_previous_day():
    assert delta(108, 54) == "+54 (+100 %)"
    assert delta(5, 0) == "+5 (n/a)"
    assert delta(0, 0) == "0"
    text = render(sample_data(previous=metrics()))
    assert "Aucune donnée la veille" in text


def test_credentials_and_commands_blocks_show_only_masked_passwords():
    text = render(sample_data())
    assert "| `root` | 31 | 27 |" in text
    assert "| `1****6` | 6 |" in text
    assert "| uname -a \\| grep `id` | 12 | 3 |" in text  # backtick : pas de bloc code cassé


def test_quota_consumption_against_daily_quotas():
    text = render(sample_data())
    assert "| virustotal | 52 | 500 | 10.4 % |" in text
    assert "| abuseipdb | 31 | 1000 | 3.1 % |" in text
    assert "Dépassements de quota en attente de rejeu : 3." in text
