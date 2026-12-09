import os
from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass(frozen=True)
class QualificationConfig:
    malicious_abuse_score: int = 75
    suspicious_abuse_score: int = 25
    malicious_vt_detections: int = 3
    suspicious_vt_detections: int = 1
    rule_id: str = "R-IOC-01"
    rule_version: str = "1.0"


def qualification_config_from_env() -> QualificationConfig:
    """Construit la configuration de qualification depuis l'environnement (.env).

    ENF-19 : seuils chargeables sans modification du code ; les valeurs par
    défaut sont celles de la règle historique R-IOC-01.
    """
    return QualificationConfig(
        malicious_abuse_score=int(
            os.getenv("QUALIFICATION_MALICIOUS_ABUSE_SCORE", "75")
        ),
        suspicious_abuse_score=int(
            os.getenv("QUALIFICATION_SUSPICIOUS_ABUSE_SCORE", "25")
        ),
        malicious_vt_detections=int(
            os.getenv("QUALIFICATION_MALICIOUS_VT_DETECTIONS", "3")
        ),
        suspicious_vt_detections=int(
            os.getenv("QUALIFICATION_SUSPICIOUS_VT_DETECTIONS", "1")
        ),
        rule_id=os.getenv("QUALIFICATION_RULE_ID", "R-IOC-01"),
        rule_version=os.getenv("QUALIFICATION_RULE_VERSION", "1.0"),
    )


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def qualify_observable(
    observable: dict,
    enrichments: list[dict],
    config: QualificationConfig | None = None,
) -> dict:
    config = config or QualificationConfig()
    abuse_score = 0
    vt_detections = 0
    sources: list[str] = []

    for enrichment in enrichments:
        if enrichment.get("status") != "enriched":
            continue
        provider = enrichment.get("provider")
        data = enrichment.get("data") or {}
        if provider == "abuseipdb":
            abuse_score = max(abuse_score, int(data.get("score") or 0))
            sources.append("abuseipdb")
        elif provider == "virustotal":
            vt_detections = max(vt_detections, int(data.get("malicious") or 0))
            sources.append("virustotal")

    if abuse_score >= config.malicious_abuse_score or vt_detections >= config.malicious_vt_detections:
        classification = "malicious"
        reason = "malicious threshold reached"
    elif abuse_score >= config.suspicious_abuse_score or vt_detections >= config.suspicious_vt_detections:
        classification = "suspicious"
        reason = "suspicious threshold reached"
    else:
        classification = "unknown"
        reason = "no qualification threshold reached"

    return {
        "observable": observable["normalized_value"],
        "observable_type": observable["type"],
        "classification": classification,
        "rule_id": config.rule_id,
        "rule_version": config.rule_version,
        "reason": reason,
        "evidence": {
            "abuseipdb_score": abuse_score,
            "virustotal_malicious": vt_detections,
            "sources": sorted(set(sources)),
        },
        "qualified_at": _now(),
    }
