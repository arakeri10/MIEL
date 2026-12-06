"""Mesure des indicateurs de performance DevOps de la stack MIEL.

Produit, dans un dossier horodaté, les données brutes (CSV), l'environnement de
mesure (JSON) et un résumé comparé aux objectifs (Markdown).

Exemples (depuis la racine du dépôt, Docker lancé) :

    python tests/integration/measure.py                       # tout, 5 répétitions
    python tests/integration/measure.py --runs 1 --only startup_warm,e2e   # démo
    python tests/integration/measure.py --only e2e --ssh      # e2e via vraie connexion SSH locale

ATTENTION : startup_cold supprime les volumes du projet de mesure (miel-it par
défaut, jamais la stack "miel"). Le script n'utilise que des données factices.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import miel_stack as stack

# ---------------------------------------------------------------------------
# Objectifs, fixés AVANT les mesures (6 décembre 2026). Toute modification doit
# être tracée dans l'historique Git avec sa justification.
#   seuil = valeur à ne pas dépasser (exigence minimale)
#   cible = valeur visée
# ---------------------------------------------------------------------------
TARGETS = {
    "startup_cold_s": {
        "label": "Démarrage à froid (volumes vides, init BDD comprise)",
        "unit": "s", "seuil": 180, "cible": 120,
        "source": "Analyse équipe : délai de --wait-timeout de la CI (120 s) ; "
                  "le Pi doit être opérationnel en moins de 3 min après installation.",
    },
    "startup_warm_s": {
        "label": "Démarrage à chaud (volumes existants, ex. reboot du Pi)",
        "unit": "s", "seuil": 90, "cible": 60,
        "source": "Analyse équipe : fenêtre d'aveuglement du honeypot après un reboot.",
    },
    "recovery_s": {
        "label": "Reprise automatique après crash d'un service",
        "unit": "s", "seuil": 60, "cible": 30,
        "source": "Analyse équipe : pas de perte d'événements (Cowrie écrit sur disque, "
                  "le pipeline reprend à l'offset), mais retard d'affichage limité à 1 min.",
    },
    "e2e_s": {
        "label": "Délai écriture Cowrie -> lecture par le pipeline",
        "unit": "s", "seuil": 10, "cible": 5,
        "source": "Contrainte de conception : POLL_INTERVAL_SECONDS = 2 s, plus marge "
                  "pour l'enrichissement CTI.",
    },
    "mem_total_mib": {
        "label": "Mémoire totale de la stack au repos",
        "unit": "MiB", "seuil": 1536, "cible": 1024,
        "source": "Contrainte matérielle : Raspberry Pi 5 4 Go, garder au moins "
                  "60 % de la RAM pour le système.",
    },
}

ALL_STEPS = ("startup_cold", "startup_warm", "resources", "e2e", "recovery")
RECOVERY_SERVICES = ("pipeline", "postgres", "grafana", "cowrie")


class Recorder:
    """Accumule les mesures brutes et les écrit en CSV au fil de l'eau."""

    def __init__(self, out_dir: Path) -> None:
        self.rows: list[dict] = []
        self.path = out_dir / "raw_measurements.csv"
        with self.path.open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerow(["timestamp_utc", "metric", "run", "service", "value", "unit"])

    def add(self, metric: str, run: int, value: float, service: str = "stack") -> None:
        if metric in TARGETS:
            unit = TARGETS[metric]["unit"]
        elif metric.startswith("mem"):
            unit = "MiB"
        elif metric.startswith("cpu"):
            unit = "%"  # docker stats : 100 % = un cœur entier
        else:
            unit = "s"
        row = {"timestamp_utc": datetime.now(UTC).isoformat(timespec="seconds"),
               "metric": metric, "run": run, "service": service,
               "value": round(value, 3), "unit": unit}
        self.rows.append(row)
        with self.path.open("a", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerow(row.values())
        print(f"  [{metric}] run {run} {service}: {row['value']} {unit}")


# --------------------------------------------------------------------- étapes

def measure_startup(rec: Recorder, runs: int, cold: bool) -> None:
    metric = "startup_cold_s" if cold else "startup_warm_s"
    print(f"\n== {TARGETS[metric]['label']} ({runs} run(s))")
    for run in range(1, runs + 1):
        stack.down(volumes=cold)
        start = time.monotonic()
        stack.compose("up", "-d", timeout=300)
        per_service = stack.wait_healthy(timeout=300)
        total = time.monotonic() - start
        for service, delay in per_service.items():
            rec.add(f"{metric}_per_service", run, delay, service)
        rec.add(metric, run, total)


def _parse_mib(text: str) -> float:
    value = text.split("/")[0].strip()
    units = {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "kB": 1 / 1024, "MB": 1, "GB": 1024, "B": 1 / 1024**2}
    for suffix, factor in units.items():
        if value.endswith(suffix):
            return float(value[: -len(suffix)]) * factor
    return float(value)


# Délai avant la mesure « au repos » : 20 s ne suffisaient pas, Grafana était
# encore en initialisation (66-81 % de CPU lors de la validation du 06/12/2026).
RESOURCES_SETTLE_SECONDS = 60


def measure_resources(rec: Recorder, samples: int) -> None:
    print(f"\n== Ressources au repos ({samples} échantillon(s), "
          f"après {RESOURCES_SETTLE_SECONDS} s de stabilisation)")
    stack.up()
    time.sleep(RESOURCES_SETTLE_SECONDS)
    names = {stack.container_name(s): s for s in stack.SERVICES}
    for run in range(1, samples + 1):
        out = stack.docker("stats", "--no-stream", "--format", "{{json .}}", *names).stdout
        total = 0.0
        for line in out.splitlines():
            data = json.loads(line)
            service = names.get(data["Name"], data["Name"])
            mem = _parse_mib(data["MemUsage"])
            total += mem
            rec.add("mem_mib", run, mem, service)
            rec.add("cpu_percent", run, float(data["CPUPerc"].rstrip("%")), service)
        rec.add("mem_total_mib", run, total)
        time.sleep(2)


def measure_e2e(rec: Recorder, samples: int, use_ssh: bool) -> None:
    mode = "connexion SSH réelle sur 127.0.0.1" if use_ssh else "injection dans cowrie.json, sans réseau"
    print(f"\n== Délai Cowrie -> pipeline ({samples} échantillon(s), {mode})")
    stack.up()
    for run in range(1, samples + 1):
        before = stack.pipeline_offset()
        if use_ssh:
            start = stack.ssh_probe()
        else:
            _, lines = stack.fake_session_lines()
            stack.inject_cowrie_events(lines)
            start = time.monotonic()
        stack.wait_offset_above(before, timeout=60, poll=0.1)
        rec.add("e2e_s", run, time.monotonic() - start, "ssh" if use_ssh else "injection")
        time.sleep(1)


def measure_recovery(rec: Recorder, runs: int) -> None:
    print(f"\n== Reprise après crash ({runs} run(s) par service)")
    stack.up()
    for service in RECOVERY_SERVICES:
        for run in range(1, runs + 1):
            restarts = stack.restart_count(service)
            start = time.monotonic()
            stack.crash(service)
            stack.wait_recovered(service, restarts, timeout=180)
            rec.add("recovery_s", run, time.monotonic() - start, service)
            stack.wait_healthy(timeout=180)  # toute la stack saine avant le crash suivant


# -------------------------------------------------------------------- rapport

def environment(args: argparse.Namespace) -> dict:
    def run(*cmd: str) -> str:
        try:
            return subprocess.run(cmd, check=False, capture_output=True, text=True, cwd=stack.REPO_DIR,
                                  timeout=30).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return "inconnu"

    return {
        "date_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_commit": run("git", "rev-parse", "HEAD"),
        "git_branch": run("git", "rev-parse", "--abbrev-ref", "HEAD"),
        "git_dirty": bool(run("git", "status", "--porcelain", "--untracked-files=no")),
        "host_os": platform.platform(),
        "host_machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "docker_server": run("docker", "version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"),
        "docker_mem_total_bytes": run("docker", "info", "--format", "{{.MemTotal}}"),
        "compose_project": stack.PROJECT,
        "parameters": {"runs": args.runs, "samples": args.samples, "steps": args.only, "ssh": args.ssh},
        "resolution": {
            "startup": "sondage de l'état Docker toutes les 0,5 s ; healthchecks start_interval 2 s",
            "recovery": "sondage toutes les 0,25 s ; inclut la détection par healthcheck (start_interval 2 s)",
            "e2e": "sondage de l'offset toutes les 0,1 s via docker exec (latence d'exec incluse, ~0,1-0,5 s)",
            "resources": f"docker stats après {RESOURCES_SETTLE_SECONDS} s de stabilisation, "
                         "un relevé toutes les ~2 s ; CPU en % d'un cœur",
        },
    }


def summarize(rows: list[dict], env: dict, out_dir: Path) -> str:
    lines = [
        "# Mesures MIEL — résumé", "",
        f"- Date : {env['date_utc']}",
        (f"- Version testée : `{env['git_commit'][:10]}` (branche `{env['git_branch']}`"
         f"{', modifications locales non commitées' if env['git_dirty'] else ''})"),
        f"- Hôte : {env['host_os']} ({env['host_machine']}, {env['cpu_count']} CPU) ; Docker {env['docker_server']}",
        f"- Données brutes : `{(out_dir / 'raw_measurements.csv').name}` ; environnement : `environment.json`",
        "", "| Indicateur | Service | n | min | médiane | max | écart-type | seuil | cible | verdict |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    groups: dict[tuple[str, str], list[float]] = {}
    for row in rows:
        if row["metric"] in TARGETS:
            groups.setdefault((row["metric"], row["service"]), []).append(row["value"])
    for (metric, service), values in groups.items():
        target = TARGETS[metric]
        worst = max(values)
        if worst <= target["cible"]:
            verdict = "cible atteinte"
        elif worst <= target["seuil"]:
            verdict = "seuil respecté, cible non atteinte"
        else:
            verdict = "**seuil dépassé**"
        stdev = statistics.stdev(values) if len(values) > 1 else 0.0
        lines.append(
            f"| {target['label']} | {service} | {len(values)} | {min(values):.2f} | "
            f"{statistics.median(values):.2f} | {worst:.2f} | {stdev:.2f} | "
            f"{target['seuil']} {target['unit']} | {target['cible']} {target['unit']} | {verdict} |")
    lines += ["", "Verdict calculé sur la valeur la plus défavorable (max) de chaque série.", "",
              "## Sources des objectifs", ""]
    lines += [f"- **{t['label']}** : {t['source']}" for t in TARGETS.values()]
    lines += ["", "## Résolution de mesure", ""]
    lines += [f"- {k} : {v}" for k, v in env["resolution"].items()]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=5, help="répétitions par mesure de démarrage/reprise")
    parser.add_argument("--samples", type=int, default=10, help="échantillons pour e2e et ressources")
    parser.add_argument("--only", default=",".join(ALL_STEPS),
                        help=f"étapes, séparées par des virgules : {','.join(ALL_STEPS)}")
    parser.add_argument("--ssh", action="store_true",
                        help="e2e via une vraie connexion SSH vers le Cowrie local (127.0.0.1)")
    parser.add_argument("--out", type=Path, default=None, help="dossier de sortie")
    parser.add_argument("--keep", action="store_true", help="laisser la stack démarrée à la fin")
    args = parser.parse_args()

    steps = [s.strip() for s in args.only.split(",") if s.strip()]
    unknown = set(steps) - set(ALL_STEPS)
    if unknown:
        parser.error(f"étape(s) inconnue(s) : {', '.join(sorted(unknown))}")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = args.out or Path(__file__).resolve().parent / "results" / stamp
    out_dir.mkdir(parents=True, exist_ok=True)
    env = environment(args)
    (out_dir / "environment.json").write_text(json.dumps(env, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Projet Compose : {stack.PROJECT} ; résultats : {out_dir}")

    print("Construction de l'image du pipeline (non mesurée)...")
    stack.compose("build", "-q", timeout=900)

    rec = Recorder(out_dir)
    try:
        if "startup_cold" in steps:
            measure_startup(rec, args.runs, cold=True)
        if "startup_warm" in steps:
            measure_startup(rec, args.runs, cold=False)
        if "resources" in steps:
            measure_resources(rec, args.samples)
        if "e2e" in steps:
            measure_e2e(rec, args.samples, args.ssh)
        if "recovery" in steps:
            measure_recovery(rec, args.runs)
    finally:
        summary = summarize(rec.rows, env, out_dir)
        (out_dir / "summary.md").write_text(summary, encoding="utf-8")
        print("\n" + summary)
        if not args.keep:
            stack.down(volumes=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
