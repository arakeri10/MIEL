"""Mise en forme Markdown du rapport journalier (fonctions pures, sans base).

Les six sections suivent l'exigence EF-09 du cahier des charges : volumes,
nouveaux IoCs, principaux attaquants, malwares détectés, état de la file de
traitement, évolution par rapport à la veille. Les blocs de la matrice 204
(identifiants/commandes fréquents en section 3, quota d'API en section 5)
complètent ces sections. Les mots de passe n'apparaissent que masqués par la
fonction SQL ``mask_secret`` du dashboard (EF-08/EF-26, ENF-07).
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any
from zoneinfo import ZoneInfo

SECTION_TITLES = (
    "1. Volumes",
    "2. Nouveaux IoCs",
    "3. Principaux attaquants",
    "4. Malwares détectés",
    "5. État de la file de traitement",
    "6. Évolution par rapport à la veille",
)
FILES_LIMIT = 20
TARGET_SECONDS = 60
DAILY_QUOTAS = {"abuseipdb": 1000, "virustotal": 500}  # comptes gratuits, CdC chapitre 5

EVOLUTION_ROWS = (
    ("sessions", "Sessions"),
    ("source_ips", "Adresses IP sources distinctes"),
    ("events", "Événements"),
    ("login_success", "Connexions réussies"),
    ("login_failed", "Connexions échouées"),
    ("commands", "Commandes saisies"),
    ("new_observables", "Nouveaux observables"),
    ("new_iocs", "Nouveaux IoCs (malicious + suspicious)"),
)


def cell(value: Any) -> str:
    """Valeur de cellule de tableau Markdown (vide -> tiret, `|` échappé)."""
    if value is None or value == "":
        return "–"
    return str(value).replace("|", "\\|").replace("\n", " ")


def code(value: Any) -> str:
    if value in (None, ""):
        return "–"
    return cell(value) if "`" in str(value) else f"`{cell(value)}`"


def fmt_dt(value: datetime | None, tz: ZoneInfo) -> str:
    return value.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S") if value else "–"


def fmt_evidence(evidence: dict[str, Any] | None) -> str:
    if not evidence:
        return "–"
    return ", ".join(f"{k}={'+'.join(v) if isinstance(v, list) else v}"
                     for k, v in sorted(evidence.items()))


def delta(current: int, previous: int) -> str:
    diff = current - previous
    if previous == 0:
        return f"{diff:+d} (n/a)" if diff else "0"
    return f"{diff:+d} ({diff / previous * 100:+.0f} %)"


def table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines


def _counts(mapping: dict[str, int], label: str) -> list[str]:
    if not mapping:
        return [f"_Aucun(e) {label}._"]
    return table([label.capitalize(), "Nombre"], [[cell(k), v] for k, v in mapping.items()])


def render_report(data: dict[str, Any], day: date, start: datetime, end: datetime,
                  tz: ZoneInfo, generated_at: datetime, duration_s: float) -> str:
    cur, prev = data["current"], data["previous"]
    out = [
        f"# Rapport journalier MIEL — {day.isoformat()}",
        "",
        f"- Période couverte : {fmt_dt(start, tz)} → {fmt_dt(end, tz)} ({tz.key})",
        f"- Généré le : {fmt_dt(generated_at, tz)} ({tz.key})",
        f"- Instantané de la base : {fmt_dt(data['snapshot_at'], tz)}",
        "- Source : PostgreSQL `miel`, compte applicatif en transaction lecture seule",
        (f"- Durée de génération (collecte + mise en forme) : {duration_s:.2f} s "
        f"(cible < {TARGET_SECONDS} s, CdC §1.2 et §8)"),
        "",
    ]
    if cur["events"] == 0:
        out += [
            ("> **Aucun événement collecté sur cette période.** Dernier événement en base "
            f"avant la fin de la période : {fmt_dt(data['last_event_before_end'], tz)}. "
            "Vérifier la disponibilité du honeypot et du pipeline (trou de collecte possible)."),
            "",
        ]

    # 1. Volumes
    out += [f"## {SECTION_TITLES[0]}", ""]
    out += table(["Indicateur", "Valeur"], [
        ["Sessions", cur["sessions"]],
        ["Adresses IP sources distinctes", cur["source_ips"]],
        ["Événements", cur["events"]],
        ["Connexions réussies / échouées", f"{cur['login_success']} / {cur['login_failed']}"],
        ["Commandes saisies", cur["commands"]],
        ["Nouveaux observables", cur["new_observables"]],
    ])
    out += ["", "Sessions par protocole :", ""] + _counts(data["sessions_by_protocol"], "protocole")
    out += ["", "Événements par type :", ""] + _counts(data["events_by_type"], "type d'événement")
    types = sorted(set(data["active_observables_by_type"]) | set(data["new_observables_by_type"]))
    out += ["", "Observables par type :", ""]
    out += table(["Type", "Vus dans la journée", "Dont nouveaux"], [
        [t, data["active_observables_by_type"].get(t, 0), data["new_observables_by_type"].get(t, 0)]
        for t in types]) if types else ["_Aucun observable._"]

    # 2. Nouveaux IoCs
    iocs = data["new_iocs"]
    by_class = {c: sum(1 for i in iocs if i["classification"] == c) for c in ("malicious", "suspicious")}
    out += ["", f"## {SECTION_TITLES[1]}", "",
            (f"{cur['new_observables']} observable(s) vu(s) pour la première fois ; "
            f"{len(iocs)} qualifié(s) en IoC (malicious : {by_class['malicious']}, "
            f"suspicious : {by_class['suspicious']}). Dernière qualification connue de chaque "
            "observable ; règle et valeurs d'enrichissement indiquées (CdC §8, qualification)."),
            ""]
    out += table(["Classification", "Type", "Valeur", "Règle", "Motif", "Preuves", "Première vue"], [
        [i["classification"], i["type"], code(i["value"]), f"{i['rule_id']} v{i['rule_version']}",
         cell(i["reason"]), cell(fmt_evidence(i["evidence"])), fmt_dt(i["first_seen"], tz)]
        for i in iocs]) if iocs else ["_Aucun nouvel IoC._"]

    # 3. Principaux attaquants
    attackers = data["top_attackers"]
    out += ["", f"## {SECTION_TITLES[2]}", "",
            (f"Top {len(attackers)} des adresses sources par nombre de sessions "
            "(score AbuseIPDB et pays issus du cache d'enrichissement)."), ""]
    out += table(["#", "IP source", "Sessions", "Événements", "Connexions réussies", "Échecs",
                  "Commandes", "Pays", "Score AbuseIPDB", "Qualification"], [
        [n, code(a["ip"]), a["sessions"], a["events"], a["login_success"], a["login_failed"],
         a["commands"], cell(a["country"]), cell(a["abuse_score"]), cell(a["classification"])]
        for n, a in enumerate(attackers, start=1)]) if attackers else ["_Aucun attaquant._"]
    out += ["", "Identifiants les plus tentés :", ""]
    out += table(["Identifiant", "Tentatives", "Dont réussies"], [
        [code(u["username"]), u["attempts"], u["successes"]] for u in data["top_usernames"]
    ]) if data["top_usernames"] else ["_Aucun identifiant._"]
    out += ["", "Mots de passe les plus tentés (masqués, EF-26) :", ""]
    out += table(["Mot de passe (masqué)", "Tentatives"], [
        [code(p["masked"]), p["attempts"]] for p in data["top_passwords"]
    ]) if data["top_passwords"] else ["_Aucun mot de passe._"]
    out += ["", "Commandes les plus fréquentes (tronquées à 200 caractères) :", ""]
    out += table(["Commande", "Occurrences", "IP sources distinctes"], [
        [code(c["command"]), c["n"], c["source_ips"]] for c in data["top_commands"]
    ]) if data["top_commands"] else ["_Aucune commande._"]

    # 4. Malwares détectés
    files, downloads = data["files"], data["download_events"]
    detected = [f for f in files if (f["vt_malicious"] or 0) > 0]
    out += ["", f"## {SECTION_TITLES[3]}", "",
            (f"Événements de transfert de fichiers : {sum(downloads.values())} "
            f"({', '.join(f'{k}={v}' for k, v in downloads.items()) or 'aucun'}). "
            f"Empreintes et URL vues dans la journée : {len(files)}, dont "
            f"**{len(detected)} détectée(s) malveillante(s) par VirusTotal**."), ""]
    if files:
        out += table(["Type", "Empreinte / URL", "Origine (événement Cowrie)", "VT malicious",
                      "VT suspicious", "Statut VT", "Qualification"], [
            [f["type"], code(f["value"]), cell(f["origin"]), cell(f["vt_malicious"]),
             cell(f["vt_suspicious"]), cell(f["vt_status"]), cell(f["classification"])]
            for f in files[:FILES_LIMIT]])
        if len(files) > FILES_LIMIT:
            out += ["", f"_… et {len(files) - FILES_LIMIT} autre(s) (triés par détections décroissantes)._"]
    else:
        out += ["_Aucun fichier ni URL._"]

    # 5. État de la file de traitement
    queue, coverage = data["queue"], data["coverage"]
    out += ["", f"## {SECTION_TITLES[4]}", "",
            f"Instantané au {fmt_dt(data['snapshot_at'], tz)} (la file ne conserve que l'état courant).", ""]
    if queue:
        out += table(["Fournisseur", "Type", "Dernier motif", "En attente", "Plus ancien",
                      "Tentatives max", "En file ≥ 24 h"], [
            [q["provider"], q["type"], cell(q["last_status"]), q["pending"], fmt_dt(q["oldest"], tz),
             q["max_attempts"], q["older_than_24h"]] for q in queue])
    else:
        out += ["File d'enrichissement vide : aucun observable en attente."]
    out += ["", ("Couverture de l'enrichissement des observables vus dans la journée "
            "(couples observable × fournisseur attendu) :"), ""]
    if coverage:
        expected = sum(c["expected"] for c in coverage)
        ok = sum(c["final"] + c["pending_recent"] for c in coverage)
        out += table(["Type", "Attendus", "État final", "En file < 24 h", "En file ≥ 24 h", "Sans état"], [
            [c["type"], c["expected"], c["final"], c["pending_recent"], c["pending_old"], c["missing"]]
            for c in coverage])
        out += ["", (f"Taux conforme (état final ou en file < 24 h) : {ok}/{expected} "
                f"= {ok / expected * 100:.1f} % (cible 100 %, CdC §8).")]
    else:
        out += ["_Aucun observable éligible dans la journée._"]
    out += ["", ("Quota d'API consommé dans la journée (résultats reçus ; minorant, le cache ne "
            "garde que le dernier résultat par observable) :"), ""]
    out += table(["Fournisseur", "Résultats reçus", "Quota journalier", "Part du quota"], [
        [provider, data["api_results"].get(provider, 0), quota,
         f"{data['api_results'].get(provider, 0) / quota * 100:.1f} %"]
        for provider, quota in DAILY_QUOTAS.items()])
    quota_hits = sum(q["pending"] for q in queue if q["last_status"] in ("quota_reached", "rate_limit"))
    out += ["", f"Dépassements de quota en attente de rejeu : {quota_hits}."]

    # 6. Évolution par rapport à la veille
    out += ["", f"## {SECTION_TITLES[5]}", ""]
    out += table(["Indicateur", "Veille", "Jour", "Variation"], [
        [label, prev[key], cur[key], delta(cur[key], prev[key])] for key, label in EVOLUTION_ROWS])
    if prev["events"] == 0:
        out += ["", "_Aucune donnée la veille : variations relatives non calculables (n/a)._"]

    out += ["", "---", "",
            ("_Rapport généré automatiquement par `app.reporting` (EF-09). "
            "Mots de passe capturés uniquement masqués (EF-26)._"), ""]
    return "\n".join(out)
