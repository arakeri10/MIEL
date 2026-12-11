# Pipeline MIEL

Le pipeline lit les logs JSONL de Cowrie, extrait les événements, normalise
les observables et prépare les données pour PostgreSQL.

## Organisation du code

Un dossier par étape, sous `app/` à la racine du dépôt :

| Module | Rôle |
|---|---|
| `app/__main__.py` | point d'entrée (`python -m app`), enchaîne les étapes |
| `app/parsing/parsing.py` | lecture incrémentale des logs Cowrie (offset) et extraction des indicateurs |
| `app/enrichment/enrichment.py` | service d'enrichissement (cache, quotas, retries) et initialisation depuis `.env` |
| `app/enrichment/API/` | un client par API : `abuseipdb.py`, `virustotal.py`, format commun dans `results.py` |
| `app/qualification/qualification.py` | verdict par observable à partir des enrichissements |
| `app/database/database.py` | payload versionné transmis à l'adaptateur PostgreSQL |
| `app/database/connection.py` | connexion PostgreSQL (`POSTGRES_*`, compte `miel_app`), reconnexion après coupure |
| `app/database/writer.py` | adaptateur : écrit le payload dans `sessions`, `events`, `observables`, `behavioral_artifacts` |
| `app/reporting/` | rapport journalier en Markdown (`python -m app.reporting [--date AAAA-MM-JJ]`), écrit dans `reports/` ; planifié à 06:00 par le timer systemd `miel-rapport` |

## Utilisation

Depuis la racine du dépôt :

```powershell
python -m pip install -r requirements.txt
python -m app --once --no-db --log-path tests/fixtures/cowrie-sample.txt --offset-path data/.offset-essai
```

Démo complète (tests de lecture puis pipeline sur `demo/sample_data/`) :

```powershell
python demo/demo.py
```

Le mode `--once` traite le fichier puis s'arrête. Sans cette option, le
pipeline reste actif et relit le fichier selon `POLL_INTERVAL_SECONDS`
(deux secondes par défaut).

Options disponibles :

| Option | Description | Valeur par défaut |
|---|---|---|
| `--log-path` | fichier JSONL Cowrie | `COWRIE_LOG_PATH` dans `.env` |
| `--offset-path` | fichier de reprise | `OFFSET_PATH` dans `.env` |
| `--once` | traite une seule fois puis s'arrête | désactivé (boucle continue) |
| `--no-db` | affiche le payload au lieu de l'écrire dans PostgreSQL (local, démo) | désactivé (écriture en base) |

Avec la base (mode par défaut, utilisé dans Docker), l'offset n'est sauvegardé
qu'après l'écriture du lot dans PostgreSQL : si la base est indisponible, le lot
est relu au tour suivant, et les contraintes UNIQUE de la base (`event_uid`)
empêchent les doublons. Avec `--no-db`, l'offset est sauvegardé à la lecture.
En Docker, il est conservé dans le volume `pipeline-state`.

## Format envoyé à la BDD

```json
{
  "schema_version": "1.0",
  "source": "miel-pipeline",
  "generated_at": "...",
  "records": [
    {
      "session": {},
      "event": {
        "event_uid": "...",
        "session_id": "...",
        "event_type": "...",
        "source_event_type": "...",
        "occurred_at": "...",
        "raw_event": {}
      },
      "observables": [],
      "artifacts": [],
      "enrichments": [],
      "qualifications": []
    }
  ]
}
```

La BDD doit utiliser `event.event_uid` comme clé stable et unique pour
l'idempotence. Les providers CTI sont conservés dans le dépôt, mais leur
orchestration et la qualification sont branchées : les enrichissements alimentent le cache
(table `enrichments`) et les qualifications sont écrites dans la table `qualifications`.

## Tests

Depuis la racine du dépôt (`python -m pytest` ajoute la racine au chemin
d'import, ce qui rend le package `app` importable) :

```powershell
python -m pytest
```

La configuration affiche une vérification simple, puis un résumé des résultats
concrets : nombres d'événements, observables extraits et offsets. Les détails
internes des tests sont capturés pour garder la console lisible.
Pour diagnostiquer spécifiquement le lecteur et afficher ses messages,
utiliser :

```powershell
python -m pytest tests/test_parsing.py -v -s
```

Les tests couvrent la lecture incrémentale, la reprise par offset et
l'extraction des IP/URL/hash et des artefacts comportementaux.
