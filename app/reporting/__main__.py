"""CLI du rapport journalier.

    python -m app.reporting                     # rapport de la veille (mode planifié)
    python -m app.reporting --date 2026-12-09   # rapport d'un jour donné (à la demande)

Code de sortie : 0 rapport écrit, 1 échec (base injoignable, configuration...).
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from app.reporting.config import load_config
from app.reporting.generator import generate_report
from app.reporting.queries import connect_readonly
from app.reporting.render import TARGET_SECONDS

LOGGER = logging.getLogger("miel.reporting")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m app.reporting",
                                     description="Génère le rapport journalier MIEL (Markdown).")
    parser.add_argument("--date", type=date.fromisoformat, default=None,
                        help="jour du rapport AAAA-MM-JJ (défaut : la veille)")
    parser.add_argument("--output-dir", type=Path, default=None,
                        help="dossier de sortie (défaut : MIEL_REPORT_DIR ou <dépôt>/reports)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s : %(message)s")
    try:
        config = load_config()
        tz = ZoneInfo(config.timezone)
        day = args.date or (datetime.now(tz).date() - timedelta(days=1))
        with connect_readonly(config) as conn:
            result = generate_report(conn, day, args.output_dir or config.output_dir, tz, config.top_n)
    except Exception as exc:  # noqa: BLE001 — timer : une ligne de log exploitable plutôt qu'une trace brute
        LOGGER.error("échec du rapport journalier : %s: %s", type(exc).__name__, exc)
        return 1
    level = logging.INFO if result.duration_s < TARGET_SECONDS else logging.WARNING
    LOGGER.log(level, "rapport du %s écrit : %s (%.2f s, cible < %d s)",
               day.isoformat(), result.path, result.duration_s, TARGET_SECONDS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
