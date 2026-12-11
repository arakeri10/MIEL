"""Lecture incrémentale des logs JSONL de Cowrie et extraction des indicateurs."""

import hashlib
import json
import logging
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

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
    """Lit les lignes complètes depuis le dernier offset sauvegardé et sauvegarde le nouvel offset."""
    events, _, _ = _read_events(log_path, offset_path, save=True)
    return events


def read_new_batch(
    log_path: Path, offset_path: Path, max_lines: int | None = None
) -> tuple[list[dict], int, int]:
    """Comme read_new_events, mais SANS sauvegarder l'offset.

    Renvoie (événements, offset de départ, nouvel offset) : l'appelant sauvegarde l'offset avec
    save_offset() seulement une fois les événements écrits en base, pour ne rien
    perdre si la base est indisponible. max_lines limite la taille du lot.
    """
    return _read_events(log_path, offset_path, save=False, max_lines=max_lines)


def _read_events(
    log_path: Path, offset_path: Path, *, save: bool, max_lines: int | None = None
) -> tuple[list[dict], int, int]:
    log_path = Path(log_path)
    offset = start_offset = load_offset(offset_path)
    events: list[dict] = []
    lines_read = 0
    invalid_lines = 0

    with log_path.open("rb") as log_file:
        if offset > log_path.stat().st_size:
            LOGGER.warning("Journal Cowrie tronqué ou renouvelé ; offset remis à zéro")
            print("fichier tronqué ou renouvelé, offset remis à 0")
            offset = 0

        log_file.seek(offset)
        while max_lines is None or lines_read < max_lines:
            line = log_file.readline()
            if not line.endswith(b"\n"):
                if line:
                    LOGGER.info("Ligne JSONL incomplète ; elle sera relue au prochain passage")
                    print("ligne incomplète ignorée (sera relue plus tard) :", line)
                break

            offset += len(line)
            lines_read += 1
            if save:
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

    # Journalisé uniquement s'il y a du nouveau (ou des lignes invalides) : un tour de
    # boucle à vide reste silencieux. Le récapitulatif périodique est assuré par la
    # boucle principale (SUMMARY_INTERVAL_SECONDS dans app/__main__.py).
    if lines_read or invalid_lines:
        LOGGER.info(
            "Lecture Cowrie terminée : lignes=%d événements=%d JSON_invalides=%d offset=%d",
            lines_read,
            len(events),
            invalid_lines,
            offset,
        )
    else:
        LOGGER.debug("Lecture Cowrie terminée : aucune nouvelle ligne (offset=%d)", offset)
    if save:
        LOGGER.debug("Offset sauvegardé dans %s : %d octets", _display_path(offset_path), offset)
    return events, start_offset, offset


_URL_PATTERN = re.compile(r"https?://[^\s\"'<>;&|)`$]+", re.IGNORECASE)
_SHA256_PATTERN = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])")


def _event_uid(event: dict) -> str:
    """Génère un identifiant stable et unique par événement en hachant son contenu canonique."""
    payload = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalized_url(value: str) -> str:
    cleaned = value.rstrip(".,;:!?)]")
    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.netloc:
        return cleaned
    return urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path,
        parsed.query,
        parsed.fragment,
    ))


def _observable(observable_type: str, value: str, normalized_value: str | None = None) -> dict:
    if normalized_value is None:
        if observable_type == "url":
            normalized_value = _normalized_url(value)
        else:
            normalized_value = value
    return {
        "type": observable_type,
        "value": value,
        "normalized_value": normalized_value,
    }


def _add_observable(observables: list[dict], observable: dict) -> None:
    key = (observable["type"], observable["normalized_value"])
    if not any((item["type"], item["normalized_value"]) == key for item in observables):
        observables.append(observable)


def extract_event(event: dict) -> dict:
    """Convert one Cowrie event into the pipeline's normalized contract."""
    if not isinstance(event, dict):
        raise TypeError("event must be a dictionary")

    event_id = _event_uid(event)
    event_type = str(event.get("eventid", "unknown"))
    message = str(event.get("message", ""))
    input_value = str(event.get("input", ""))
    searchable_text = f"{message} {input_value}"
    observables: list[dict] = []
    artifacts: list[dict] = []

    source_ip = str(event["src_ip"]) if event.get("src_ip") is not None else None
    if source_ip:
        _add_observable(observables, _observable("ip", source_ip))

    for match in _URL_PATTERN.findall(searchable_text):
        _add_observable(observables, _observable("url", match.rstrip(".,;:!?)]")))

    hash_candidates = {
        str(event[field])
        for field in ("sha256", "shasum", "sha256sum", "hash")
        if event.get(field)
    }
    hash_candidates.update(_SHA256_PATTERN.findall(searchable_text))
    for candidate in hash_candidates:
        if _SHA256_PATTERN.fullmatch(candidate):
            _add_observable(observables, _observable("sha256", candidate))

    username = event.get("username")
    password = event.get("password")
    command = event.get("input") if event_type == "cowrie.command.input" else None
    for artifact_type, value in (
        ("username", username),
        ("password_attempt", password),
        ("command", command),
    ):
        if value is not None and str(value) != "":
            artifacts.append({"type": artifact_type, "value": str(value)})

    session = {
        "session_id": event.get("session"),
        "src_ip": source_ip,
        "src_port": event.get("src_port"),
        "dst_port": event.get("dst_port"),
        "sensor": event.get("sensor", "cowrie"),
        "started_at": event.get("timestamp"),
    }

    return {
        "event": {
            "event_uid": event_id,
            "session_id": event.get("session"),
            "event_type": event_type,
            "source_event_type": event_type,
            "occurred_at": event.get("timestamp"),
            "raw_event": event,
        },
        "session": session,
        "observables": observables,
        "artifacts": artifacts,
    }


def extract_events(events: list[dict]) -> list[dict]:
    """Extract and deduplicate normalized events by their stable event UID."""
    normalized: list[dict] = []
    seen: set[str] = set()
    for event in events:
        result = extract_event(event)
        event_uid = result["event"]["event_uid"]
        if event_uid not in seen:
            seen.add(event_uid)
            normalized.append(result)
    return normalized
