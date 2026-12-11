#!/usr/bin/env python3
"""
MIEL — lancer et gérer la base PostgreSQL depuis Python.

Ce script pilote le conteneur "db" de docker compose. Il n'a besoin que de
Python 3.8+ et de Docker : aucune bibliothèque à installer, et la base n'a pas
besoin d'être exposée sur un port (ENF-07), tout passe par "docker compose exec".

À lancer depuis la racine du dépôt (là où se trouve docker-compose.yml) :

    python database/miel_db.py start            # démarre la base et crée les tables
    python database/miel_db.py status           # migrations + nombre de lignes par table
    python database/miel_db.py demo             # charge 3 attaques fictives
    python database/miel_db.py export           # exporte CSV + iocs.json
    python database/miel_db.py import DOSSIER   # réimporte un export CSV
    python database/miel_db.py roundtrip        # preuve : export -> réimport dans une base neuve -> comparaison
    python database/miel_db.py test             # lance les tests SQL sur une base miel_test
    python database/miel_db.py stop             # arrête le conteneur (les données restent)

Les identifiants viennent du fichier .env (lu par docker compose) : rien n'est
écrit en dur ici.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

DATABASE_DIR = Path(__file__).resolve().parent          # .../database
REPO_DIR = DATABASE_DIR.parent                          # racine du dépôt

# Tables exportées, dans l'ordre des clés étrangères (parents d'abord).
# schema_migrations n'est pas exportée : la base cible doit déjà avoir été
# initialisée avec les mêmes migrations (vérifié à l'import).
TABLES = [
    ("sessions",              ["sensor", "session_id"]),
    ("events",                ["event_id"]),
    ("observables",           ["observable_id"]),
    ("event_observables",     ["event_id", "observable_id"]),
    ("behavioral_artifacts",  ["artifact_id"]),
    ("ingestion_checkpoints", ["source"]),
    ("enrichments",           ["provider", "type", "normalized_value"]),
    ("qualifications",        ["observable_type", "normalized_value", "rule_id", "rule_version"]),
]
# Colonnes "GENERATED ALWAYS AS IDENTITY" dont il faut recaler la séquence après import.
IDENTITY_COLUMNS = [("events", "event_id"), ("observables", "observable_id"),
                    ("behavioral_artifacts", "artifact_id")]
MANIFEST = "manifest.json"
# Tables exportées aussi en JSON (IoCs qualifiés — critère EF-23 « CSV et JSON »).
IOCS_JSON_TABLES = ("enrichments", "qualifications")
# Colonnes jsonb re-transformées en objets JSON (pas en chaînes) dans iocs.json.
IOCS_JSON_NESTED = {"enrichments": ("data",), "qualifications": ("evidence",)}
IOCS_JSON_NAME = "iocs.json"
DB_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class MielError(Exception):
    """Erreur attendue : message clair, pas de trace Python."""


def log(msg: str) -> None:
    print(f"[miel] {msg}", flush=True)


# -----------------------------------------------------------------------------
# Docker compose
# -----------------------------------------------------------------------------

class Compose:
    def __init__(self, project_dir: Path, compose_file: str | None, service: str):
        self.project_dir = project_dir
        self.compose_file = compose_file
        self.service = service
        if shutil.which("docker") is None:
            raise MielError("la commande 'docker' est introuvable. Installe Docker Desktop (ou Docker Engine) puis relance.")

    def base(self) -> list[str]:
        cmd = ["docker", "compose", "--project-directory", str(self.project_dir)]
        if self.compose_file:
            cmd += ["-f", self.compose_file]
        return cmd

    def run(self, args: list[str], *, input_bytes: bytes | None = None, check: bool = True,
            capture: bool = True, timeout: float | None = None) -> subprocess.CompletedProcess:
        cmd = self.base() + args
        try:
            proc = subprocess.run(cmd, input=input_bytes, timeout=timeout,
                                  stdout=subprocess.PIPE if capture else None,
                                  stderr=subprocess.PIPE if capture else None)
        except subprocess.TimeoutExpired:
            raise MielError(f"délai dépassé pour : {' '.join(cmd)}")
        if check and proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", "replace").strip()
            raise MielError(f"échec de « {' '.join(args[:3])} … » (code {proc.returncode})\n{err}")
        return proc

    def psql(self, sql: str | None = None, *, db: str | None = None, file_stdin: bytes | None = None,
             extra: list[str] | None = None, tuples: bool = False, check: bool = True,
             env: dict[str, str] | None = None, capture: bool = True) -> subprocess.CompletedProcess:
        """Lance psql DANS le conteneur, avec le compte admin du .env (POSTGRES_USER)."""
        exec_env = dict(env or {})
        if db is not None:
            if not DB_NAME_RE.match(db):
                raise MielError(f"nom de base invalide : {db!r}")
            exec_env["MIEL_TARGET_DB"] = db
        args = ["exec", "-T"]
        for k, v in exec_env.items():
            args += ["-e", f"{k}={v}"]
        args += [self.service, "sh", "-c",
                 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "${MIEL_TARGET_DB:-$POSTGRES_DB}" "$@"',
                 "psql"]
        if tuples:
            args += ["-tA"]
        args += extra or []
        if sql is not None:
            args += ["-c", sql]
        return self.run(args, input_bytes=file_stdin, check=check, capture=capture)

    def query(self, sql: str, db: str | None = None) -> str:
        return self.psql(sql, db=db, tuples=True).stdout.decode("utf-8").strip()

    def is_running(self) -> bool:
        proc = self.run(["ps", "--status", "running", "--services"], check=False)
        return proc.returncode == 0 and self.service in proc.stdout.decode().split()


def wait_ready(c: Compose, timeout_s: int = 90) -> None:
    """Attend que PostgreSQL accepte les connexions TCP (comme le healthcheck)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = c.run(["exec", "-T", c.service, "sh", "-c",
                      'pg_isready -q -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'], check=False)
        if proc.returncode == 0:
            return
        time.sleep(1)
    logs = c.run(["logs", "--tail", "30", c.service], check=False).stdout.decode("utf-8", "replace")
    raise MielError(f"la base n'est pas prête après {timeout_s} s. Derniers logs :\n{logs}")


def require_running(c: Compose) -> None:
    if not c.is_running():
        raise MielError(f"le service '{c.service}' ne tourne pas. Lance d'abord : python database/miel_db.py start")


def apply_migrations(c: Compose, db: str | None = None) -> None:
    """Rejoue le script d'init : applique les migrations manquantes (idempotent).

    Indispensable quand le volume existait déjà : Docker ne relance pas
    /docker-entrypoint-initdb.d dans ce cas, et la base resterait sans tables.
    On copie le script et les migrations du dépôt dans le conteneur : ça marche
    même si le docker-compose.yml de l'équipe ne monte pas ces dossiers.
    """
    tmp = f"/tmp/miel_init_{os.getpid()}_{int(time.time())}"
    c.run(["exec", "-T", c.service, "mkdir", "-p", tmp])
    try:
        c.run(["cp", str(DATABASE_DIR / "init" / "01_miel_init.sh"), f"{c.service}:{tmp}/01_miel_init.sh"])
        # Un clone Git sous Windows peut convertir le script en fins de ligne CRLF,
        # que bash refuse : on les retire dans la copie.
        c.run(["exec", "-T", c.service, "sed", "-i", "s/\r$//", f"{tmp}/01_miel_init.sh"])
        migrations = sorted((DATABASE_DIR / "migrations").glob("[0-9][0-9][0-9]_*.sql"))
        if not migrations:
            raise MielError(f"aucun fichier de migration (ex. 001_initial_schema.sql) dans "
                            f"{DATABASE_DIR / 'migrations'} sur ce PC. Ajoute-le dans le dépôt puis fais git pull.")
        c.run(["exec", "-T", c.service, "mkdir", "-p", f"{tmp}/migrations"])
        for m in migrations:
            c.run(["cp", str(m), f"{c.service}:{tmp}/migrations/{m.name}"])
        args = ["exec", "-T", "-e", f"MIEL_MIGRATIONS_DIR={tmp}/migrations"]
        if db:
            args += ["-e", f"POSTGRES_DB={db}"]
        args += [c.service, "bash", f"{tmp}/01_miel_init.sh"]
        proc = c.run(args, check=False)
    finally:
        c.run(["exec", "-T", c.service, "rm", "-rf", tmp], check=False)
    out = (proc.stdout or b"").decode("utf-8", "replace") + (proc.stderr or b"").decode("utf-8", "replace")
    if proc.returncode != 0:
        raise MielError("le script d'init a échoué :\n" + out.strip())
    for line in out.splitlines():
        if line.startswith("[miel-init]") and not line.endswith("Migrations appliquées :"):
            log(line.replace("[miel-init] ", ""))


def create_database(c: Compose, db: str, drop_first: bool) -> None:
    if not DB_NAME_RE.match(db):
        raise MielError(f"nom de base invalide : {db!r}")
    current = c.query("SELECT current_database()")
    if db == current:
        raise MielError(f"refus de recréer la base principale « {db} ».")
    if drop_first:
        c.psql(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)', db="postgres")
    c.psql(f'CREATE DATABASE "{db}"', db="postgres")


# -----------------------------------------------------------------------------
# Commandes
# -----------------------------------------------------------------------------

def cmd_start(c: Compose, args) -> None:
    log("démarrage du conteneur…")
    c.run(["up", "-d", c.service], capture=True)
    wait_ready(c)
    log("PostgreSQL répond. Application des migrations manquantes…")
    apply_migrations(c)
    cmd_status(c, args)


def cmd_status(c: Compose, args) -> None:
    require_running(c)
    db = getattr(args, "db", None)
    if c.query("SELECT to_regclass('public.schema_migrations') IS NOT NULL", db=db) != "t":
        raise MielError("aucune table MIEL dans cette base : lance « python database/miel_db.py start ».")
    print()
    print(c.psql("SELECT version, description, applied_at::timestamp(0) AS appliquee_le "
                 "FROM schema_migrations ORDER BY version", db=db).stdout.decode())
    counts = " UNION ALL ".join(
        f"SELECT '{t}' AS table_name, count(*) AS lignes FROM {t}" for t, _ in TABLES)
    print(c.psql(counts, db=db).stdout.decode())


def cmd_demo(c: Compose, args) -> None:
    require_running(c)
    sql = (DATABASE_DIR / "demo" / "demo_data.sql").read_bytes()
    c.psql(db=args.db, file_stdin=sql, extra=["-f", "-"])
    log("données de démonstration chargées (relançable : pas de doublons).")
    # Ce que Grafana verra (il ne lit que les vues grafana_*).
    for title, q in [
        ("IP sources (vue grafana_source_ips)",
         "SELECT src_ip, event_count, session_count, first_seen::timestamp(0) FROM grafana_source_ips ORDER BY event_count DESC"),
        ("Tentatives de connexion, mots de passe masqués (vue grafana_login_attempts)",
         "SELECT * FROM grafana_login_attempts ORDER BY 1"),
        ("Commandes les plus tapées (vue grafana_commands_stats)",
         "SELECT command, count FROM grafana_commands_stats ORDER BY count DESC, command"),
    ]:
        print(f"\n== {title}")
        print(c.psql(q, db=args.db).stdout.decode().rstrip())


def table_columns(c: Compose, table: str, db: str | None) -> list[str]:
    out = c.query(
        "SELECT string_agg(column_name, ',' ORDER BY ordinal_position) FROM information_schema.columns "
        f"WHERE table_schema = 'public' AND table_name = '{table}'", db=db)
    if not out:
        raise MielError(f"table {table} absente de la base.")
    return out.split(",")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def table_fingerprint(c: Compose, table: str, key: list[str], db: str | None) -> str:
    """Empreinte du contenu d'une table (toutes colonnes, ordre stable)."""
    order = ", ".join(key)
    return c.query(f"SELECT md5(coalesce(string_agg(t::text, E'\\n' ORDER BY {order}), '')) FROM {table} t", db=db)


def do_export(c: Compose, out_dir: Path, db: str | None) -> Path:
    require_running(c)
    if out_dir.exists():
        raise MielError(f"le dossier {out_dir} existe déjà : choisis un autre --out (on n'écrase jamais un export).")
    out_dir.mkdir(parents=True)
    migrations = c.query("SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations", db=db)
    manifest = {"format": "miel-csv-export/1",
                "exported_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "database": c.query("SELECT current_database()", db=db),
                "migrations": migrations.split(",") if migrations else [],
                "tables": {}}
    # Toutes les tables dans UNE transaction REPEATABLE READ : export cohérent
    # même si le pipeline écrit pendant ce temps. On sépare les tables par un
    # marqueur pour n'appeler psql qu'une fois.
    marker = "#MIEL-TABLE#"
    script = ["BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"]
    for table, key in TABLES:
        cols = table_columns(c, table, db)
        script.append(f"\\echo {marker}{table}")
        script.append(f"COPY (SELECT {', '.join(cols)} FROM {table} ORDER BY {', '.join(key)}) "
                      "TO STDOUT WITH (FORMAT csv, HEADER true, ENCODING 'UTF8');")
    script.append("COMMIT;")
    proc = c.psql(db=db, file_stdin="\n".join(script).encode(), extra=["-f", "-"])
    data = proc.stdout
    parts = data.split((marker).encode())
    if parts[0].strip():
        raise MielError("sortie inattendue de psql pendant l'export.")
    iocs_rows: dict[str, list[dict]] = {}
    for part in parts[1:]:
        name, _, body = part.partition(b"\n")
        table = name.decode().strip()
        path = out_dir / f"{table}.csv"
        path.write_bytes(body)
        rows = sum(1 for _ in csv.reader(body.decode("utf-8").splitlines(True))) - 1
        manifest["tables"][table] = {"file": path.name, "rows": rows, "sha256": sha256_file(path)}
        if table in IOCS_JSON_TABLES:
            iocs_rows[table] = []
            for row in csv.DictReader(body.decode("utf-8").splitlines(True)):
                for col in IOCS_JSON_NESTED.get(table, ()):
                    raw = row.get(col)
                    if raw:
                        try:
                            row[col] = json.loads(raw)
                        except ValueError:
                            pass
                iocs_rows[table].append(row)
    if set(manifest["tables"]) != {t for t, _ in TABLES}:
        raise MielError("export incomplet : toutes les tables n'ont pas été écrites.")
    (out_dir / MANIFEST).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    missing = [t for t in IOCS_JSON_TABLES if t not in iocs_rows]
    if missing:
        raise MielError(f"export JSON incomplet : tables manquantes {missing}.")
    iocs = {"format": "miel-iocs-export/1",
            "exported_at": manifest["exported_at"],
            "database": manifest["database"],
            "migrations": manifest["migrations"],
            "note": "IoCs qualifiés en JSON (EF-23, préparation MISP/STIX)",
            "tables": {t: {"rows": len(iocs_rows[t]), "data": iocs_rows[t]} for t in IOCS_JSON_TABLES}}
    (out_dir / IOCS_JSON_NAME).write_text(json.dumps(iocs, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_dir


def cmd_export(c: Compose, args) -> None:
    out = Path(args.out) if args.out else REPO_DIR / "exports" / dt.datetime.now().strftime("miel_%Y%m%d_%H%M%S")
    do_export(c, out, args.db)
    m = json.loads((out / MANIFEST).read_text(encoding="utf-8"))
    for t, info in m["tables"].items():
        log(f"{t:<22} {info['rows']:>8} lignes -> {out / info['file']}")
    j = json.loads((out / IOCS_JSON_NAME).read_text(encoding="utf-8"))
    for t, info in j["tables"].items():
        log(f"{t:<22} {info['rows']:>8} lignes -> {out / IOCS_JSON_NAME} (JSON)")
    log(f"export terminé : {out}")
    log("attention : ces fichiers contiennent les mots de passe tentés en clair, ne pas les versionner.")


def validate_export(c: Compose, src: Path, db: str | None) -> dict:
    """Contrôles AVANT de toucher la base : rien n'est écrit si un fichier est suspect."""
    mf = src / MANIFEST
    if not mf.is_file():
        raise MielError(f"{mf} introuvable : ce dossier n'est pas un export MIEL.")
    try:
        manifest = json.loads(mf.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise MielError(f"{MANIFEST} illisible : {e}")
    if manifest.get("format") != "miel-csv-export/1":
        raise MielError(f"format d'export inconnu : {manifest.get('format')!r}")
    target_migrations = c.query("SELECT string_agg(version, ',' ORDER BY version) FROM schema_migrations", db=db)
    if manifest.get("migrations") != (target_migrations.split(",") if target_migrations else []):
        raise MielError(f"l'export vient d'un schéma {manifest.get('migrations')}, la base cible est en "
                        f"{target_migrations}. Applique les mêmes migrations avant d'importer.")
    for table, _ in TABLES:
        info = manifest.get("tables", {}).get(table)
        if not info:
            raise MielError(f"table {table} absente du manifeste.")
        path = src / f"{table}.csv"
        if info.get("file") != path.name or not path.is_file():
            raise MielError(f"fichier {path} manquant.")
        if sha256_file(path) != info.get("sha256"):
            raise MielError(f"{path.name} a été modifié ou est corrompu (empreinte SHA-256 différente).")
        with path.open(encoding="utf-8", newline="") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            rows = sum(1 for _ in reader)
        expected = table_columns(c, table, db)
        if header is None or sorted(header) != sorted(expected):
            raise MielError(f"{path.name} : colonnes {header} au lieu de {expected}.")
        if rows != info.get("rows"):
            raise MielError(f"{path.name} : {rows} lignes au lieu de {info.get('rows')} annoncées.")
        info["columns"] = header
    return manifest


def do_import(c: Compose, src: Path, db: str | None, replace: bool) -> dict:
    require_running(c)
    src = src.resolve()
    manifest = validate_export(c, src, db)

    # Copie des CSV dans le conteneur (psql \copy les lit côté conteneur).
    stamp = f"/tmp/miel_import_{os.getpid()}_{int(time.time())}"
    c.run(["exec", "-T", c.service, "mkdir", "-p", stamp])
    try:
        for table, _ in TABLES:
            c.run(["cp", str(src / f"{table}.csv"), f"{c.service}:{stamp}/{table}.csv"])

        tables_sql = ", ".join(t for t, _ in TABLES)
        lines = ["\\set ON_ERROR_STOP on", "BEGIN;", "SET LOCAL search_path = public;",
                 # Empêche le pipeline d'écrire pendant l'import.
                 f"LOCK TABLE {tables_sql} IN ACCESS EXCLUSIVE MODE;"]
        if replace:
            lines.append(f"TRUNCATE {tables_sql} RESTART IDENTITY;")
        else:
            lines.append("""DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM sessions) OR EXISTS (SELECT 1 FROM events) OR EXISTS (SELECT 1 FROM observables)
     OR EXISTS (SELECT 1 FROM ingestion_checkpoints) THEN
    RAISE EXCEPTION 'La base cible contient déjà des données. Relancer avec --replace pour les remplacer.';
  END IF; END $$;""")
        # Les compteurs (event_count, occurrences, first/last_seen) viennent du CSV :
        # on coupe les triggers pour ne pas les recompter. Ce mode coupe aussi les
        # clés étrangères, d'où les vérifications explicites plus bas.
        lines.append("SET LOCAL session_replication_role = replica;")
        for table, _ in TABLES:
            cols = ", ".join(manifest["tables"][table]["columns"])
            lines.append(f"\\copy {table} ({cols}) FROM '{stamp}/{table}.csv' WITH (FORMAT csv, HEADER true, ENCODING 'UTF8')")
        lines.append("SET LOCAL session_replication_role = origin;")
        for table, col in IDENTITY_COLUMNS:
            lines.append(f"SELECT setval(pg_get_serial_sequence('{table}', '{col}'), "
                         f"COALESCE((SELECT max({col}) FROM {table}), 0) + 1, false) \\g /dev/null")
        expected = {t: manifest["tables"][t]["rows"] for t, _ in TABLES}
        checks = [
            ("événements sans session",
             "SELECT count(*) FROM events e WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.sensor = e.sensor AND s.session_id = e.session_id)"),
            ("liens vers un événement absent",
             "SELECT count(*) FROM event_observables l WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.event_id = l.event_id)"),
            ("liens vers un observable absent",
             "SELECT count(*) FROM event_observables l WHERE NOT EXISTS (SELECT 1 FROM observables o WHERE o.observable_id = l.observable_id)"),
            ("artefacts sans événement",
             "SELECT count(*) FROM behavioral_artifacts a WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.event_id = a.event_id)"),
            ("sessions dont event_count est faux",
             "SELECT count(*) FROM sessions s WHERE event_count <> (SELECT count(*) FROM events e WHERE e.sensor = s.sensor AND e.session_id = s.session_id)"),
        ]
        checks += [(f"nombre de lignes de {t} ≠ {n}", f"SELECT abs(count(*) - {int(n)}) FROM {t}") for t, n in expected.items()]
        body = "\n".join(f"  IF ({q}) <> 0 THEN RAISE EXCEPTION 'Import refusé : %', {sql_literal(label)}; END IF;"
                         for label, q in checks)
        lines.append(f"DO $$ BEGIN\n{body}\nEND $$;")
        lines.append("COMMIT;")
        c.psql(db=db, file_stdin="\n".join(lines).encode("utf-8"), extra=["-f", "-"])
    finally:
        c.run(["exec", "-T", c.service, "rm", "-rf", stamp], check=False)
    return manifest


def sql_literal(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def cmd_import(c: Compose, args) -> None:
    manifest = do_import(c, Path(args.dossier), args.db, args.replace)
    for t, info in manifest["tables"].items():
        log(f"{t:<22} {info['rows']:>8} lignes importées")
    log("import terminé et vérifié (clés, compteurs, nombres de lignes). En cas d'erreur, rien n'aurait été écrit.")


def cmd_roundtrip(c: Compose, args) -> None:
    """Export de la base -> import dans une base neuve -> comparaison table par table."""
    require_running(c)
    scratch = args.scratch_db
    out = REPO_DIR / "exports" / dt.datetime.now().strftime("roundtrip_%Y%m%d_%H%M%S")
    log(f"1/4 export de la base principale vers {out}")
    do_export(c, out, args.db)
    log(f"2/4 création d'une base vide « {scratch} » et application des migrations")
    create_database(c, scratch, drop_first=True)
    try:
        apply_migrations(c, scratch)
        log("3/4 réimport du CSV dans cette base")
        do_import(c, out, scratch, replace=False)
        log("4/4 comparaison du contenu, table par table")
        ok = True
        for table, key in TABLES:
            a = table_fingerprint(c, table, key, args.db)
            b = table_fingerprint(c, table, key, scratch)
            same = a == b
            ok &= same
            log(f"   {table:<22} {'IDENTIQUE' if same else 'DIFFÉRENT'}")
        # Les vues Grafana doivent aussi donner exactement la même chose.
        for view in ["grafana_attack_events", "grafana_source_ips", "grafana_login_attempts",
                     "grafana_credentials_stats", "grafana_commands_stats"]:
            q = f"SELECT md5(coalesce(string_agg(v::text, E'\\n' ORDER BY v::text), '')) FROM {view} v"
            same = c.query(q, db=args.db) == c.query(q, db=scratch)
            ok &= same
            log(f"   vue {view:<26} {'IDENTIQUE' if same else 'DIFFÉRENTE'}")
        # Une nouvelle insertion doit fonctionner après import (séquences recalées).
        c.psql("INSERT INTO sessions (sensor, session_id, src_ip, started_at) VALUES ('cowrie','rt-check','192.0.2.99', now()); "
               "INSERT INTO events (event_uid, sensor, session_id, event_type, source_event_type, occurred_at) "
               "VALUES ('rt-check-1','cowrie','rt-check','session_connect','cowrie.session.connect', now());", db=scratch)
        log("   insertion après import : OK (pas de conflit d'identifiant)")
    finally:
        if not args.keep:
            c.psql(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)', db="postgres")
    if not ok:
        raise MielError("l'aller-retour CSV a modifié des données.")
    log("aller-retour CSV réussi : aucune donnée perdue ni modifiée.")


def cmd_test(c: Compose, args) -> None:
    require_running(c)
    db = args.test_db
    log(f"création d'une base de test vide « {db} »")
    create_database(c, db, drop_first=True)
    try:
        apply_migrations(c, db)
        sql = (DATABASE_DIR / "tests" / "test_001_initial_schema.sql").read_bytes()
        proc = c.psql(db=db, file_stdin=sql, extra=["-f", "-"], check=False)
        out = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        print(out.rstrip())
        if proc.returncode != 0:
            raise MielError("des tests ont échoué (voir ci-dessus).")
        log("tous les tests SQL passent.")
    finally:
        if not args.keep:
            c.psql(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)', db="postgres")


def cmd_stop(c: Compose, args) -> None:
    c.run(["stop", c.service])
    log("base arrêtée. Les données sont conservées dans le volume.")


# -----------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Lancer et gérer la base PostgreSQL de MIEL (via docker compose).")
    p.add_argument("--project-dir", default=str(REPO_DIR), help="dossier du docker-compose.yml (défaut : racine du dépôt)")
    p.add_argument("-f", "--compose-file", help="fichier compose à utiliser (défaut : celui du dossier projet)")
    p.add_argument("--service", default="postgres", help="nom du service PostgreSQL (défaut : postgres)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("start", help="démarre la base et applique les migrations manquantes").set_defaults(fn=cmd_start, db=None)
    s = sub.add_parser("status", help="migrations appliquées et nombre de lignes par table")
    s.add_argument("--db"); s.set_defaults(fn=cmd_status)
    s = sub.add_parser("demo", help="charge des attaques fictives pour la démonstration")
    s.add_argument("--db"); s.set_defaults(fn=cmd_demo)
    s = sub.add_parser("export", help="exporte toutes les tables en CSV")
    s.add_argument("--out", help="dossier de sortie (doit ne pas exister)")
    s.add_argument("--db"); s.set_defaults(fn=cmd_export)
    s = sub.add_parser("import", help="réimporte un export CSV (base vide, ou --replace)")
    s.add_argument("dossier")
    s.add_argument("--replace", action="store_true", help="vide les tables avant l'import")
    s.add_argument("--db"); s.set_defaults(fn=cmd_import)
    s = sub.add_parser("roundtrip", help="prouve que export + réimport ne perd rien")
    s.add_argument("--scratch-db", default="miel_roundtrip")
    s.add_argument("--keep", action="store_true", help="garder la base de vérification")
    s.add_argument("--db"); s.set_defaults(fn=cmd_roundtrip)
    s = sub.add_parser("test", help="lance les tests SQL sur une base de test jetable")
    s.add_argument("--test-db", default="miel_test")
    s.add_argument("--keep", action="store_true")
    s.set_defaults(fn=cmd_test)
    sub.add_parser("stop", help="arrête le conteneur (données conservées)").set_defaults(fn=cmd_stop)

    args = p.parse_args(argv)
    try:
        c = Compose(Path(args.project_dir).resolve(), args.compose_file, args.service)
        args.fn(c, args)
    except MielError as e:
        print(f"[miel] ERREUR : {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"[miel] ERREUR fichier : {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[miel] interrompu.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
