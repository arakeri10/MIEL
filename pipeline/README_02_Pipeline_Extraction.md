# Pipeline MIEL

Le pipeline lit les logs JSONL de Cowrie, extrait les événements, normalise
les observables et prépare les données pour PostgreSQL.

## Utilisation

Depuis le dossier `pipeline` :

```powershell
python -m pip install -r requirements.txt
python __main__.py --once --log-path tests/fixtures/cowrie-sample.txt
```

Le mode `--once` traite le fichier puis s'arrête. Sans cette option, le
pipeline reste actif et relit le fichier selon `POLL_INTERVAL_SECONDS`
(deux secondes par défaut).

Options disponibles :

| Option | Description | Valeur par défaut |
|---|---|---|
| `--log-path` | fichier JSONL Cowrie | `COWRIE_LOG_PATH` ou `tests/fixtures/cowrie-sample.txt` |
| `--offset-path` | fichier de reprise | `OFFSET_PATH` ou `.offset` |
| `--once` | traite une seule fois | désactivé |

L'offset est sauvegardé après chaque lecture. En Docker, il est conservé dans
le volume `pipeline-state` pour éviter les doublons après redémarrage.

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
l'idempotence. Les tableaux `enrichments` et `qualifications` sont vides tant
que les étapes CTI et qualification ne sont pas branchées.

## Tests

```powershell
python -m pytest tests\unit
```

La configuration affiche une vérification simple, puis un résumé des résultats
concrets : statuts API, nombres d'événements, observables extraits, offsets et
qualifications. Les détails internes des tests sont capturés pour garder la
console lisible.
Pour diagnostiquer spécifiquement le lecteur et afficher ses messages,
utiliser :

```powershell
python -m pytest tests\unit\test_reader.py -v -s
```

Les tests couvrent la lecture incrémentale, la reprise par offset, l'extraction des IP/URL/hash, les artefacts comportementaux, l'enrichissement et la qualification.
