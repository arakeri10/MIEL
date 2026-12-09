# MIEL — Responsable Base de données PostgreSQL

## Mission

Concevoir et maintenir le modèle de données PostgreSQL permettant de conserver de manière fiable les événements, sessions, observables, enrichissements et IoCs de MIEL.

## Responsabilités

- Concevoir le schéma relationnel PostgreSQL.
- Définir les tables et relations.
- Garantir l’intégrité des données.
- Définir les clés primaires / étrangères.
- Définir les contraintes d’unicité.
- Créer les index utiles.
- Préparer les migrations.
- Préparer l’initialisation automatique du schéma.
- Définir les requêtes utiles au pipeline et à Grafana.
- Conserver l’historique nécessaire aux analyses temporelles.

## Entités minimales envisagées

```text
sessions
events
observables
behavioral_artifacts
enrichments
qualifications       (migration 003 : classification par observable et version de règle)
iocs                 (vue grafana_iocs : qualifications malicious/suspicious)
```

## Exemple de relations

```text
session
  └── events
        ├── observables
        │     └── enrichments
        │           └── qualification / ioc
        └── behavioral_artifacts
```

## Entrées

- Modèle produit par le pipeline.
- Données d’enrichissement CTI.
- Besoins de visualisation Grafana.
- Besoins de reporting.

## Sorties attendues

- Schéma SQL documenté.
- Scripts de migration.
- Scripts d’initialisation.
- Index.
- Requêtes de contrôle.
- Documentation des tables.

## Interface avec Pipeline

Définir ensemble :
- structure des événements ;
- structure des observables ;
- stratégie de déduplication ;
- transaction / idempotence ;
- comportement en cas de doublon.

## Interface avec CTI

Stocker :
- résultat brut utile ;
- source d’enrichissement ;
- date ;
- état ;
- score ;
- règle appliquée ;
- version de la règle ;
- qualification.

## Interface avec Grafana

Fournir :
- vues ou requêtes simples ;
- champs temporels propres ;
- index adaptés ;
- documentation des tables à interroger.

## Interface avec DevOps

Fournir :
- nom de la base ;
- utilisateur attendu ;
- scripts de migration ;
- scripts d’initialisation ;
- stratégie de sauvegarde recommandée.

Le responsable DevOps gère le conteneur, la persistance et les scripts de backup ; le responsable BDD définit **ce qui doit être sauvegardé et comment restaurer la cohérence**.

## Tests à réaliser

- Insertion d’une session.
- Insertion d’événements multiples.
- Déduplication d’un observable.
- Contrainte FK.
- Reprise après doublon.
- Requêtes Grafana représentatives.
- Performances sur plusieurs milliers d’événements.
- Migration du schéma.

## Critères de réussite

- Pas de perte de données.
- Pas de duplication incohérente.
- Modèle documenté.
- Requêtes rapides sur la volumétrie cible.
- Historique conservé.
- Schéma extensible vers MISP / STIX.

## Hors périmètre

- Configuration du serveur Linux.
- Dashboard Grafana.
- Appels aux APIs CTI.
- Politique réseau.
- Docker Compose global.
