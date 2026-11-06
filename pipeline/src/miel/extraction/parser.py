import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit


_URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_SHA256_PATTERN = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])")


def _event_uid(event: dict) -> str:
    event_uuid = event.get("uuid")
    if event_uuid:
        return str(event_uuid)
    payload = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalized_ip(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _normalized_url(value: str) -> str:
    parsed = urlsplit(value.rstrip(".,;:"))
    if not parsed.scheme or not parsed.netloc:
        return value.rstrip(".,;:")
    return parsed.geturl()


def _observable(observable_type: str, value: str) -> dict:
    return {
        "type": observable_type,
        "value": value,
        "normalized_value": value.lower() if observable_type != "sha256" else value.lower(),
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

    for field in ("src_ip", "dst_ip"):
        normalized = _normalized_ip(event.get(field))
        if normalized:
            _add_observable(observables, _observable("ip", normalized))

    for match in _URL_PATTERN.findall(searchable_text):
        _add_observable(observables, _observable("url", _normalized_url(match)))

    for field in ("sha256", "shasum", "sha256sum", "hash"):
        value = event.get(field)
        candidates = [str(value)] if value else _SHA256_PATTERN.findall(searchable_text)
        for candidate in candidates:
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
        "src_ip": _normalized_ip(event.get("src_ip")),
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
