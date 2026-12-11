"""Génération d'un rapport journalier : collecte, mise en forme, archivage horodaté."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from datetime import time as dtime
from pathlib import Path
from zoneinfo import ZoneInfo

from app.reporting import queries
from app.reporting.render import render_report


@dataclass(frozen=True)
class ReportResult:
    path: Path
    duration_s: float


def day_bounds(day: date, tz: ZoneInfo) -> tuple[datetime, datetime]:
    """[00:00, 24:00[ du jour dans le fuseau donné (23 h ou 25 h aux changements d'heure)."""
    start = datetime.combine(day, dtime.min, tzinfo=tz)
    end = datetime.combine(day + timedelta(days=1), dtime.min, tzinfo=tz)
    return start, end


def report_filename(day: date, generated_at: datetime) -> str:
    """Nom horodaté : une régénération à la demande n'écrase jamais l'archive."""
    return f"rapport-journalier_{day.isoformat()}_{generated_at:%Y%m%dT%H%M%S}.md"


def generate_report(conn, day: date, output_dir: Path, tz: ZoneInfo,
                    top_n: int = 10, now: datetime | None = None) -> ReportResult:
    started = time.perf_counter()
    generated_at = (now or datetime.now(tz)).astimezone(tz)
    start, end = day_bounds(day, tz)
    previous_start, _ = day_bounds(day - timedelta(days=1), tz)

    data = queries.collect(conn, start, end, previous_start, top_n)
    text = render_report(data, day, start, end, tz, generated_at, time.perf_counter() - started)

    output_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    path = output_dir / report_filename(day, generated_at)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)  # écriture atomique : jamais de rapport à moitié écrit
    return ReportResult(path, time.perf_counter() - started)
