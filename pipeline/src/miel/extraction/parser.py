import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit, urlunsplit


_URL_PATTERN = re.compile(r"https?://[^\s\"'<>;&|)`$]+", re.IGNORECASE)
_SHA256_PATTERN = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])")


def _event_uid(event: dict) -> str:
    """Génère un identifiant stable et unique par événement en hachant son contenu canonique."""
    payload = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalized_ip(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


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
            normalized_value = value.lower()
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

    source_ip = _normalized_ip(event.get("src_ip"))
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
