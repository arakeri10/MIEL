# MIEL — Responsable Pipeline & Extraction

## Mission

Développer la partie du pipeline qui transforme les événements bruts de Cowrie en **données structurées exploitables** par le reste de MIEL.

Le rôle couvre la lecture des logs, le parsing, l’extraction, la normalisation et la déduplication.

## Responsabilités

- Lire `cowrie.json` de manière incrémentale.
- Éviter de retraiter les mêmes événements.
- Reprendre correctement après un redémarrage.
- Parser les principaux événements Cowrie.
- Extraire :
  - adresse IP source ;
  - port ;
  - horodatage ;
  - identifiants tentés ;
  - mots de passe tentés ;
  - commandes ;
  - URL ;
  - SHA-256 des payloads.
- Distinguer événements, observables et artefacts comportementaux.
- Normaliser les observables.
- Dédupliquer les IP, URL et hash.
- Produire des objets cohérents pour les modules d’enrichissement et de stockage.
- Journaliser les erreurs du pipeline.

## Entrées

- Fichier `cowrie.json`.
- Jeux de logs de test fournis par le responsable Cowrie.
- Contrats de données définis avec le responsable BDD.

## Sorties attendues

Exemple conceptuel d’observable :

```json
{
  "type": "ip",
  "value": "203.0.113.10",
  "first_seen": "2026-10-08T10:00:00Z",
  "last_seen": "2026-10-08T10:05:00Z",
  "occurrences": 4
}
```

## Interface avec Cowrie

Le pipeline doit connaître :
- le chemin du fichier JSON ;
- le format des événements ;
- les `eventid` à traiter ;
- les champs disponibles.

Un jeu de fixtures doit être conservé dans :

```text
pipeline/tests/fixtures/
```

## Interface avec CTI / Enrichissement

Le module d’enrichissement reçoit uniquement des observables normalisés :
- IP ;
- URL ;
- SHA-256.

Le pipeline ne doit pas lui envoyer directement les logs Cowrie bruts.

## Interface avec PostgreSQL

Définir avec le responsable BDD :
- format des données ;
- clés uniques ;
- relations session / événement / observable ;
- stratégie de déduplication.

## Tests à réaliser

- Parsing d’un login échoué.
- Parsing d’un login réussi.
- Extraction d’une commande.
- Extraction d’une URL.
- Extraction d’un hash.
- Déduplication d’une IP vue plusieurs fois.
- Redémarrage du pipeline sans doublon.
- Log invalide ou incomplet.

## Critères de réussite

- Aucun événement utile perdu.
- Aucun événement retraité après reprise.
- Observables normalisés et dédupliqués.
- Tests unitaires reproductibles.

## Modules disponibles

- `miel.ingestion.reader` lit les événements JSONL de manière incrémentale.
- `miel.extraction` produit les événements, sessions, observables et artefacts normalisés.
- `miel.enrichment` route les observables vers les fournisseurs, avec cache TTL, priorité,
  limitation de débit et retry.
- `miel.qualification` applique les règles versionnées `malicious`, `suspicious` et `unknown`.

Depuis le dossier `pipeline`, installer les dépendances puis lancer les tests avec
`pytest` afin que les modules du pipeline soient résolus depuis la racine du
projet :

```powershell
python -m pip install -r requirements.txt
python -m pytest tests\unit
```

Chaque fichier de test peut également être lancé directement avec
l'interpréteur de l'environnement virtuel :

```powershell
.\.venv\Scripts\python.exe tests\unit\test_abuseipdb.py
```

Les autres fichiers de `tests\unit` suivent le même format.

## Hors périmètre

- Appels VirusTotal / AbuseIPDB.
- Définition des règles malveillant / suspect / inconnu.
- Schéma final PostgreSQL.
- Configuration Grafana.
- Docker Compose global.
