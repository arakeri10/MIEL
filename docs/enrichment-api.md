# Contrat API d'enrichissement (`enrichment-api.md`)

Contrat d'interface **Pipeline ↔ APIs CTI** — l'un des 4 contrats versionnés v1.0
(208 « Architecture consolidée »). Toute source d'enrichissement s'ajoute sans
modifier le cœur : ce document + le registre `EnrichmentService.clients` (EF-20)
suffisent. Implémentation de référence : `app/enrichment/API/` (AbuseIPDB,
VirusTotal) et le POC `app/enrichment/providers/demo.py`.

## 1. Contrat fournisseur

Un fournisseur CTI est un objet Python qui déclare :

| Élément | Contrat |
|---|---|
| `name` | str — identifiant stocké en base (`enrichments.provider`, `enrichment_queue.provider`) |
| `observable_types` | tuple des types servis parmi `ip`, `url`, `sha256` |
| `check_<type>(observable_id, value)` | une méthode par type déclaré ; `observable_id` = id de l'observable, `value` = valeur normalisée ; renvoie le résultat normalisé (§2) |
| `create()` | fabrique sans argument — exigée pour l'enregistrement par variable d'environnement (§5) |

Les clients historiques (`app/enrichment/API/abuseipdb.py`, `virustotal.py`)
respectent ce contrat ; leur mapping type par défaut figure dans
`DEFAULT_PROVIDER_TYPES` (enrichment.py) et sert de repli aux clients qui ne
déclarent pas `observable_types` (Mocks de tests, clients sans capability).

## 2. Résultat normalisé (tous fournisseurs)

Généré par `app/enrichment/API/results.py::build_result` :

| Champ | Type | Notes |
|---|---|---|
| `observable_id` | int | id de l'observable enrichi |
| `provider` | str | `name` du fournisseur |
| `status` | str | `enriched`, `not_found`, `quota_reached`, `error` |
| `requested_at` | str | horodatage ISO-8601 UTC (`…Z`) de la requête |
| `completed_at` | str | horodatage UTC de la réponse |
| `data` | dict | données normalisées propres au fournisseur (ex. `score`, `malicious`) |
| `error` | str ou null | code d'erreur (`invalid_api_key`, `quota_reached`, `timeout`, …) |
| `cache_hit` | bool | `True` si le résultat provient du cache |

Mappages HTTP constatés (abuseipdb.py / virustotal.py) :

| Cas | status | error |
|---|---|---|
| 200 | `enriched` | — |
| 404 (VirusTotal) | `not_found` | — |
| 429 | `quota_reached` | `quota_reached` |
| 401 / 403 | `error` | `invalid_api_key` |
| 400 / 422 (AbuseIPDB) | `error` | `invalid_ip_address` |
| 400 (VirusTotal) | `error` | `invalid_request` |
| timeout réseau | `error` | `timeout` |
| clé API absente | `error` | `missing_api_key` |

Seuls `enriched` et `not_found` sont mis en cache ; `quota_reached` et `error`
sont tracés dans `enrichment_queue` (ENF-11, migration 004) et rejoués par
`process_queue()` (requalification incluse via `_requalify`).

## 3. Cache

- Clé : `(provider, type, normalized_value)` — table `enrichments` (migration 002).
- TTL : `ENRICHMENT_CACHE_TTL_SECONDS` (défaut 86400 s).
- `PostgresEnrichmentCache.put` exige `requested_at` dans le résultat.
- Sans connexion PostgreSQL (tests, `--no-db`) : cache en mémoire, pas de file.

## 4. Rate limiting

`RateLimiter` par fournisseur : quotas configurés via
`VIRUSTOTAL_REQUESTS_PER_MINUTE` (défaut 4) et `ABUSEIPDB_REQUESTS_PER_DAY`
(défaut 1000). Un fournisseur sans quota configuré n'est pas limité — le
dépassement produit un statut `quota_reached` **sans appel réseau** (mis en
file, pas perdu).

## 5. Enregistrement d'un nouveau fournisseur (EF-20)

1. Créer `app/enrichment/providers/<nom>.py` respectant §1 (fabrique `create()`).
2. L'activer sans code : `ENRICHMENT_EXTRA_PROVIDERS=<nom>` (liste séparée par
   des virgules, transmise au pipeline par docker-compose). Vide par défaut →
   cœur inchangé (AbuseIPDB + VirusTotal uniquement).
3. Aucun fichier du cœur n'est modifié : le test d'architecture
   `tests/test_provider_poc.py` vérifie que (a) le POC `providers/demo.py` tient
   en < 50 lignes, (b) `enrichment.py` ne nomme aucun fournisseur fictif,
   (c) le service sert le fournisseur enregistré via le contrat public,
   (d) l'enregistrement par variable d'environnement fonctionne.

## 6. Limites connues

- La qualification R-IOC-01 ne consomme que les preuves `abuseipdb`
  (`data.score`) et `virustotal` (`data.malicious`) ; les preuves d'autres
  fournisseurs sont ignorées (test `test_qualification_ignores_demo_evidence`).
- Les types d'observables servis par le pipeline restent `ip`, `url`, `sha256`
  (priorité fixée dans `EnrichmentService.enrich`) ; un fournisseur qui
  déclare un autre type ne serait pas priorisé.
- `enrich_observable()` (enrichment.py) est le chemin legacy à deux clients
  fixes, conservé pour les tests historiques ; le chemin courant est
  `EnrichmentService.enrich()`.
