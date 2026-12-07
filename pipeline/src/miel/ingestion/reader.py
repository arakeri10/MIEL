"""Lecture incrémentale des logs JSONL de Cowrie."""

import json
import logging
from pathlib import Path

LOGGER = logging.getLogger(__name__)
LOGGER.addHandler(logging.NullHandler())


def _display_path(path: Path) -> str:
    """Affiche uniquement le nom du fichier dans les messages console."""
    return Path(path).name


def load_offset(offset_path: Path) -> int:
    """Lit l'offset, ou reprend à zéro s'il est absent ou invalide."""
    try:
        offset = int(Path(offset_path).read_text().strip())
        LOGGER.debug("Offset chargé depuis %s : %d octets", _display_path(offset_path), offset)
        print("offset chargé depuis", _display_path(offset_path), ":", offset, "octets")
        return max(0, offset)
    except (FileNotFoundError, ValueError):
        LOGGER.info("Aucun offset valide dans %s ; reprise à zéro", _display_path(offset_path))
        print("aucun offset valide trouvé dans", _display_path(offset_path), ", démarrage à 0")
        return 0


def save_offset(offset: int, offset_path: Path, *, announce: bool = True) -> None:
    """Sauvegarde atomiquement l'offset courant."""
    offset_path = Path(offset_path)
    offset_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = offset_path.with_name(offset_path.name + ".tmp")
    temporary_path.write_text(str(offset))
    temporary_path.replace(offset_path)
    if announce:
        print("offset sauvegardé dans", _display_path(offset_path), ":", offset, "octets")


def read_new_events(log_path: Path, offset_path: Path) -> list[dict]:
    """Lit les lignes complètes depuis le dernier offset sauvegardé."""
    log_path = Path(log_path)
    offset = load_offset(offset_path)
    events: list[dict] = []
    lines_read = 0
    invalid_lines = 0

    print("Fichier :", _display_path(log_path), "- offset :", offset, "octets")

    with log_path.open("rb") as log_file:
        if offset > log_path.stat().st_size:
            LOGGER.warning("Journal Cowrie tronqué ou renouvelé ; offset remis à zéro")
            print("fichier tronqué ou renouvelé, offset remis à 0")
            offset = 0

        log_file.seek(offset)
        while True:
            line = log_file.readline()
            if not line.endswith(b"\n"):
                if line:
                    LOGGER.info("Ligne JSONL incomplète ; elle sera relue au prochain passage")
                    print("ligne incomplète ignorée (sera relue plus tard) :", line)
                break

            offset += len(line)
            lines_read += 1
            save_offset(offset, offset_path, announce=False)

            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                event = json.loads(text)
            except json.JSONDecodeError:
                invalid_lines += 1
                LOGGER.warning("Ligne JSON invalide ignorée à l'offset %d octets", offset)
                print("Ligne JSON invalide ignorée (fin à l'offset", offset, "octets) :", text)
                continue
            if isinstance(event, dict):
                events.append(event)
            else:
                LOGGER.warning("Valeur JSON non objet ignorée à l'offset %d octets", offset)

    LOGGER.info(
        "Lecture Cowrie terminée : lignes=%d événements=%d JSON_invalides=%d offset=%d",
        lines_read,
        len(events),
        invalid_lines,
        offset,
    )
    print("offset sauvegardé dans", _display_path(offset_path), ":", offset, "octets")
    print(
        "Lecture terminée",
        lines_read,
        "lignes,",
        len(events),
        "événements,",
        invalid_lines,
        "lignes invalides, offset final",
        offset,
    )
    return events
