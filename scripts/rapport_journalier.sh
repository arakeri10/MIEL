#!/usr/bin/env bash
# MIEL — rapport journalier (EF-09).
# Planifié par le timer systemd miel-rapport.timer (rapport de la veille, 06:00) ; à la demande :
#   scripts/rapport_journalier.sh                    # rapport de la veille
#   scripts/rapport_journalier.sh --date 2026-12-09  # rapport d'un jour donné
# Rapports : <dépôt>/reports/ ; journal : <dépôt>/logs/rapport_journalier.log
set -uo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_FILE="$REPO_DIR/logs/rapport_journalier.log"

cd "$REPO_DIR" || exit 1
mkdir -p "$REPO_DIR/logs"
"$REPO_DIR/.venv/bin/python" -m app.reporting "$@" 2>&1 | tee -a "$LOG_FILE"
exit "${PIPESTATUS[0]}"
