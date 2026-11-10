# Pipeline MIEL

Le pipeline lit les logs JSONL de Cowrie, extrait les événements, normalise
les observables et prépare les données pour PostgreSQL.

## Utilisation

Depuis le dossier `pipeline` :

```powershell
python -m pip install -r requirements.txt
python __main__.py --once --log-path tests/fixtures/cowrie-sample.txt
```

Le mode par défaut traite le fichier une fois puis s'arrête. Le conteneur
Docker utilise le même mode batch pour éviter une boucle d'attente inutile.

Options disponibles :

| Option | Description | Valeur par défaut |
|---|---|---|
| `--log-path` | fichier JSONL Cowrie | `COWRIE_LOG_PATH` ou `tests/fixtures/cowrie-sample.txt` |
| `--offset-path` | fichier de reprise | `OFFSET_PATH` ou `.offset` |
| `--once` | traite une seule fois | mode par défaut |

L'offset est sauvegardé après chaque ligne complète. En Docker, il est conservé dans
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
l'idempotence. Les tableaux `enrichments` et `qualifications` sont réservés
aux étapes CTI et qualification, qui ne sont pas incluses dans cette branche.

## Tests

```powershell
python -m pytest tests\unit
```

La configuration affiche une vérification simple, puis un résumé des résultats
concrets : nombres d'événements, observables extraits et offsets. Les détails
internes des tests sont capturés pour garder la console lisible.
Pour diagnostiquer spécifiquement le lecteur et afficher ses messages,
utiliser :

```powershell
python -m pytest tests\unit\test_reader.py -v -s
```

Les tests couvrent la lecture incrémentale, la reprise par offset et
l'extraction des IP/URL/hash et des artefacts comportementaux.
