"""
Tests du script database/miel_db.py (export / réimport CSV et cas d'erreur).

Prérequis : la base tourne (python database/miel_db.py start).
Les tests travaillent dans une base jetable « miel_pytest » : la base « miel »
n'est jamais modifiée.

Lancer, depuis la racine du dépôt :
    python -m unittest database/tests/test_miel_db.py -v
"""

import csv
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import miel_db  # noqa: E402

DB = "miel_pytest"


def run(*args):
    return miel_db.main(["--project-dir", str(miel_db.REPO_DIR), *args])


class MielDbTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.c = miel_db.Compose(miel_db.REPO_DIR, None, "db")
        miel_db.require_running(cls.c)
        miel_db.create_database(cls.c, DB, drop_first=True)
        miel_db.apply_migrations(cls.c, DB)
        assert run("demo", "--db", DB) == 0
        cls.tmp = Path(tempfile.mkdtemp(prefix="miel_test_"))
        cls.export = cls.tmp / "export"
        assert run("export", "--db", DB, "--out", str(cls.export)) == 0

    @classmethod
    def tearDownClass(cls):
        cls.c.psql(f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)', db="postgres")
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def counts(self):
        return {t: int(self.c.query(f"SELECT count(*) FROM {t}", db=DB)) for t, _ in miel_db.TABLES}

    def copy_export(self, name):
        dst = self.tmp / name
        shutil.copytree(self.export, dst)
        return dst

    def refresh_hash(self, folder, table):
        m = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        m["tables"][table]["sha256"] = hashlib.sha256((folder / f"{table}.csv").read_bytes()).hexdigest()
        (folder / "manifest.json").write_text(json.dumps(m), encoding="utf-8")

    # --- export -------------------------------------------------------------

    def test_export_contient_toutes_les_tables(self):
        m = json.loads((self.export / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(set(m["tables"]), {t for t, _ in miel_db.TABLES})
        self.assertEqual(m["tables"]["events"]["rows"], 16)

    def test_export_refuse_d_ecraser(self):
        self.assertEqual(run("export", "--db", DB, "--out", str(self.export)), 1)

    def test_valeurs_difficiles_conservees(self):
        text = (self.export / "behavioral_artifacts.csv").read_text(encoding="utf-8")
        self.assertIn('"pass,word""2026"', text)       # virgule + guillemet
        self.assertIn("é→✓", text)                     # Unicode
        values = [r["value"] for r in csv.DictReader(io.StringIO(text, newline=""))]
        self.assertIn("echo \"pwned; ok\" > /tmp/.x\ncat /etc/passwd | grep 'root'", values)  # retour à la ligne
        self.assertIn("", values)                       # mot de passe vide (≠ NULL)

    # --- import : refus -----------------------------------------------------

    def test_import_refuse_base_non_vide(self):
        before = self.counts()
        self.assertEqual(run("import", "--db", DB, str(self.export)), 1)
        self.assertEqual(self.counts(), before)

    def test_import_refuse_csv_modifie(self):
        bad = self.copy_export("modifie")
        p = bad / "behavioral_artifacts.csv"
        p.write_text(p.read_text(encoding="utf-8").replace("root", "r00t"), encoding="utf-8")
        before = self.counts()
        self.assertEqual(run("import", "--db", DB, "--replace", str(bad)), 1)
        self.assertEqual(self.counts(), before)

    def test_import_refuse_evenement_orphelin_et_ne_touche_a_rien(self):
        bad = self.copy_export("orphelin")
        p = bad / "events.csv"
        p.write_text(p.read_text(encoding="utf-8").replace("demo0b1c2d3e", "fantome", 1), encoding="utf-8")
        self.refresh_hash(bad, "events")
        before = self.counts()
        self.assertEqual(run("import", "--db", DB, "--replace", str(bad)), 1)
        self.assertEqual(self.counts(), before)   # le TRUNCATE a bien été annulé

    def test_import_refuse_compteur_incoherent(self):
        bad = self.copy_export("compteur")
        p = bad / "sessions.csv"
        lines = p.read_text(encoding="utf-8").splitlines(True)
        header = lines[0].rstrip("\n").split(",")
        i = header.index("event_count")
        row = lines[1].rstrip("\n").split(",")
        row[i] = str(int(row[i]) + 5)
        lines[1] = ",".join(row) + "\n"
        p.write_text("".join(lines), encoding="utf-8")
        self.refresh_hash(bad, "sessions")
        self.assertEqual(run("import", "--db", DB, "--replace", str(bad)), 1)

    def test_import_refuse_colonne_manquante(self):
        bad = self.copy_export("colonnes")
        p = bad / "ingestion_checkpoints.csv"
        p.write_text("source,file_path\n", encoding="utf-8")
        self.refresh_hash(bad, "ingestion_checkpoints")
        self.assertEqual(run("import", "--db", DB, "--replace", str(bad)), 1)

    def test_import_refuse_autre_version_de_schema(self):
        bad = self.copy_export("version")
        m = json.loads((bad / "manifest.json").read_text(encoding="utf-8"))
        m["migrations"] = ["001", "002"]
        (bad / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
        self.assertEqual(run("import", "--db", DB, "--replace", str(bad)), 1)

    def test_nom_de_base_dangereux_refuse(self):
        self.assertEqual(run("status", "--db", 'x"; DROP DATABASE miel; --'), 1)

    # --- import : succès ----------------------------------------------------

    def test_replace_puis_insertion(self):
        fp = {t: miel_db.table_fingerprint(self.c, t, k, DB) for t, k in miel_db.TABLES}
        self.assertEqual(run("import", "--db", DB, "--replace", str(self.export)), 0)
        self.assertEqual({t: miel_db.table_fingerprint(self.c, t, k, DB) for t, k in miel_db.TABLES}, fp)
        # Les séquences sont recalées : une nouvelle ligne ne réutilise pas un id existant.
        new_id = self.c.query(
            "INSERT INTO sessions (sensor, session_id, src_ip, started_at) VALUES ('cowrie','t-new','192.0.2.5',now()); "
            "INSERT INTO events (event_uid, sensor, session_id, event_type, source_event_type, occurred_at) "
            "VALUES ('t-new-1','cowrie','t-new','session_connect','cowrie.session.connect',now()) RETURNING event_id", db=DB)
        self.assertEqual(new_id.splitlines()[-1], "17")
        self.c.psql("DELETE FROM sessions WHERE session_id = 't-new'", db=DB)


if __name__ == "__main__":
    unittest.main()
