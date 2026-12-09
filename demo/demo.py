#!/usr/bin/env python3
"""Lance les tests unitaires compatibles puis le pipeline une fois."""
import importlib.util
import inspect
import os
import subprocess
import sys
import tempfile
import traceback
import unittest
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
ROOT = DEMO_DIR.parent  # racine du dépôt
sys.path.insert(0, str(ROOT))


def _load_env_file(path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            os.environ.setdefault(name.strip(), value.strip().strip("\"'"))


_load_env_file(ROOT / ".env")


def _configured_path(name, default):
    value = os.getenv(name)
    path = Path(value) if value else default
    return path if path.is_absolute() else (ROOT / path).resolve()


# Structure du projet : constantes, pas de la configuration.
TESTS_PATH = ROOT / "tests"
LOG_PATH = _configured_path(
    "DEMO_LOG_PATH", DEMO_DIR / "sample_data" / "cowrie-sample.txt"
)
OFFSET_PATH = os.getenv("DEMO_OFFSET_PATH")
if OFFSET_PATH:
    OFFSET_PATH = _configured_path("DEMO_OFFSET_PATH", Path(OFFSET_PATH))

def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


DISPLAY = load(TESTS_PATH / "conftest.py")


def _cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _cases(item)
        else:
            yield item


def _test_name(case):
    return case.id().rsplit(".", 1)[-1]


def _run_case(case):
    result = unittest.TestResult()
    case.run(result)
    return not result.failures and not result.errors


ADDITIONAL_OUTPUT = {
    "test_records_get_enrichments_and_qualifications_with_cache_across_records": [
        "meme IP presente dans 2 records",
        "1 appel fournisseur puis reutilisation du cache",
        "2 enrichissements et qualification malicious sur chaque record",
    ],
    "test_record_without_observables_gets_empty_lists": [
        "record sans observable",
        "enrichments=[] et qualifications=[]",
    ],
    "test_abuseipdb_check_ip_sends_expected_request": [
        "requete simulee : GET https://api.abuseipdb.com/api/v2/check",
        "headers et parametres verifies : IP, maxAgeInDays=90",
    ],
    "test_abuseipdb_check_ip_forwards_max_age_days": [
        "requete simulee : maxAgeInDays=30",
        "parametre transmis au fournisseur",
    ],
}


PLAN_DESCRIPTIONS = {
    "test_records_get_enrichments_and_qualifications_with_cache_across_records":
        "enrichissements et qualifications avec cache",
    "test_record_without_observables_gets_empty_lists":
        "record sans observables",
    "test_abuseipdb_check_ip_sends_expected_request":
        "verifie la requete AbuseIPDB",
    "test_abuseipdb_check_ip_forwards_max_age_days":
        "transmet la periode maxAgeInDays",
}


def _print_details(test_name):
    details = ADDITIONAL_OUTPUT.get(test_name)
    if details is None:
        details = DISPLAY.TEST_TECHNICAL_OUTPUT.get(test_name, [])
    for line in details:
        print(f"      {line}")


def _short_description(name):
    return PLAN_DESCRIPTIONS.get(
        name,
        DISPLAY.TEST_DESCRIPTIONS.get(
            name, name.removeprefix("test_").replace("_", " ")
        ),
    )


TEST_FILES = {"test_parsing.py"}


def run_tests(tests_dir):
    ok = ko = 0
    for f in sorted(tests_dir.rglob("test_*.py")):
        if f.name not in TEST_FILES:
            continue
        try:
            mod = load(f)
        except Exception:  # noqa: BLE001 - un fichier de test cassé ne doit pas arrêter la démo
            print(f"[ERREUR import] {f}"); traceback.print_exc(); ko += 1
            continue

        title = DISPLAY.MODULE_TITLES.get(
            f.name, f.stem.removeprefix("test_").replace("_", " ").capitalize()
        )
        print(f"\n=== {title} ({f.name}) ===")

        suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
        cases = list(_cases(suite))
        functions = [
            (name, fn)
            for name, fn in inspect.getmembers(mod, inspect.isfunction)
            if (
                name.startswith("test_")
                and fn.__module__ == mod.__name__
                and not inspect.signature(fn).parameters
            )
        ]
        plan = DISPLAY.MODULE_TEST_PLANS.get(f.name)
        if plan is None:
            plan = [_short_description(case.id().rsplit(".", 1)[-1]) for case in cases]
            plan.extend(_short_description(name) for name, _ in functions)
        if plan:
            noun = "test" if len(plan) == 1 else "tests"
            print(f"{len(plan)} {noun} a effectuer :")
            for index, description in enumerate(plan, start=1):
                print(f"  test {index} : {description}")

        for case in cases:
            name = _test_name(case)
            passed = _run_case(case)
            result = DISPLAY.TEST_RESULTS.get(name, "assertions verifiees")
            if passed:
                ok += 1
                # Les tests du lecteur affichent déjà leur propre trace.
                if type(case).__name__ != "ReaderTests":
                    _print_details(name)
                print(f"  [OK] {result}")
                print()
            else:
                ko += 1
                print(f"  [ECHEC] {result}")
                print()

        for name, fn in functions:
            try:
                fn()
                ok += 1
                result = DISPLAY.TEST_RESULTS.get(name, "assertions verifiees")
                _print_details(name)
                print(f"  [OK] {result}")
                print()
            except Exception:  # noqa: BLE001 - toute erreur d'un test compte comme un échec
                ko += 1
                print(f"  [ECHEC] {name}")
                print()
                traceback.print_exc()
    print(f"\n=== {ok} OK, {ko} échec(s) ===")
    return ko == 0

if __name__ == "__main__":
    tests_ok = run_tests(TESTS_PATH)
    if not tests_ok:
        print("Tests en échec, pipeline non lancé.")
        sys.exit(1)
    
    with tempfile.TemporaryDirectory(prefix="miel-demo-") as directory:
        offset_path = OFFSET_PATH or Path(directory) / ".offset"
        environment = os.environ.copy()
        sys.exit(
            subprocess.call(
                [
                    sys.executable,
                    "-m",
                    "app",
                    "--once",
                    "--no-db",
                    "--log-path",
                    str(LOG_PATH),
                    "--offset-path",
                    str(offset_path),
                ],
                cwd=ROOT,
                env=environment,
            )
        )