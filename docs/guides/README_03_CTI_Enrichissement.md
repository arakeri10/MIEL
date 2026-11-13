# MIEL — Responsable CTI, Enrichissement & Qualification

## Mission

Transformer les observables produits par le pipeline en informations de **Cyber Threat Intelligence** contextualisées, puis déterminer lorsqu’un observable peut être qualifié comme IoC.

## Responsabilités

### Enrichissement
- Développer les clients d’API AbuseIPDB et VirusTotal.
- Enrichir les IP avec AbuseIPDB.
- Enrichir les URL et SHA-256 avec VirusTotal.
- Interroger VirusTotal pour les IP selon la politique de quota définie.
- Mettre en place le cache d’enrichissement.
- Éviter les requêtes redondantes.
- Gérer les erreurs réseau et réponses API invalides.
- Gérer les quotas.
- Implémenter les retries temporisés.
- Définir une logique de priorité des enrichissements.

### États d’enrichissement
Chaque observable doit porter un état clair, par exemple :
- `pending`
- `enriched`
- `not_found`
- `quota_reached`
- `error`

### Qualification
- Définir les règles :
  - malveillant ;
  - suspect ;
  - inconnu.
- Rendre les seuils configurables.
- Versionner les règles de qualification.
- Enregistrer pour chaque décision :
  - données utilisées ;
  - source ;
  - règle appliquée ;
  - version de la règle ;
  - date de qualification.

## Entrées

Observables normalisés :
- IP ;
- URL ;
- SHA-256.

## Sorties attendues

```json
{
  "observable": "203.0.113.10",
  "abuseipdb_score": 82,
  "virustotal_malicious": 4,
  "status": "malicious",
  "rule": "R-IP-01",
  "rule_version": "1.0",
  "qualified_at": "..."
}
```

## Interface avec Pipeline

Le pipeline fournit les observables normalisés.

Le module CTI ne doit pas dépendre directement du format Cowrie afin de rester réutilisable avec une future source comme Dionaea.

## Interface avec PostgreSQL

Définir avec le responsable BDD :
- structure des enrichissements ;
- historique des requêtes ;
- état courant ;
- données de qualification ;
- version de règle.

## Interface avec DevOps

Fournir :
- noms des variables d’environnement ;
- dépendances Python ;
- politique de timeout ;
- besoins en cache ;
- conditions de fonctionnement du service.

Exemple :

```text
VIRUSTOTAL_API_KEY
ABUSEIPDB_API_KEY
```

## Tests à réaliser

- IP connue AbuseIPDB.
- IP non référencée.
- URL VirusTotal.
- Hash connu.
- Quota atteint.
- Timeout API.
- Erreur 4xx / 5xx.
- Cache valide.
- Cache expiré.
- Retry après erreur.
- Qualification reproductible avec la même version de règles.

## Critères de réussite

- Tous les observables éligibles obtiennent un état traçable.
- Les quotas ne bloquent jamais l’ingestion.
- Les erreurs externes ne font pas tomber le pipeline.
- Une qualification peut toujours être expliquée après coup.
- Les règles sont configurables et versionnées.

## Hors périmètre

- Parsing de `cowrie.json`.
- Configuration réseau.
- Dashboard Grafana.
- Orchestration Docker globale.
