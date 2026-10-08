# MIEL — Responsable Grafana & Reporting

## Mission

Transformer les données stockées dans PostgreSQL en **informations lisibles et utiles** pour l’utilisateur de MIEL, via un dashboard Grafana et un rapport journalier.

## Responsabilités

### Grafana
Créer un dashboard présentant au minimum :
- volume d’attaques dans le temps ;
- top IP sources ;
- répartition géographique si les données sont disponibles ;
- identifiants les plus tentés ;
- commandes les plus fréquentes ;
- scores de réputation ;
- derniers IoCs qualifiés ;
- état de la file d’enrichissement.

### Sécurité de la restitution
- Ne pas afficher les mots de passe complets dans la vue courante.
- Prévoir une vue agrégée / masquée.
- Éviter l’exposition publique du dashboard.

### Reporting
Développer ou intégrer le rapport journalier :
- nombre d’événements ;
- nouveaux observables ;
- nouveaux IoCs ;
- principaux attaquants ;
- commandes fréquentes ;
- malwares / payloads identifiés ;
- éléments en attente d’enrichissement ;
- erreurs / quotas ;
- évolution par rapport à la veille.

## Entrées

- PostgreSQL.
- Schéma fourni par le responsable BDD.
- Besoins utilisateur définis par l’équipe.

## Sorties attendues

- Dashboard Grafana versionné.
- Export JSON des dashboards.
- Datasource PostgreSQL provisionnable.
- Requêtes documentées.
- Script ou module de reporting.
- Exemple de rapport généré.

## Interface avec PostgreSQL

Définir avec le responsable BDD :
- tables nécessaires ;
- vues éventuelles ;
- champs temporels ;
- index nécessaires ;
- requêtes coûteuses à optimiser.

## Interface avec DevOps

Tout ce qui est nécessaire à Grafana doit pouvoir être provisionné automatiquement.

Prévoir par exemple :

```text
grafana/
├── provisioning/
│   ├── datasources/
│   └── dashboards/
└── dashboards/
```

Le responsable DevOps se charge de monter ces fichiers dans le conteneur Grafana.

## Tests à réaliser

- Connexion PostgreSQL.
- Chargement automatique du dashboard.
- Rafraîchissement périodique.
- Affichage d’un nouvel événement.
- Affichage d’un nouvel IoC.
- Test avec base vide.
- Test avec volumétrie importante.
- Vérification que les mots de passe ne sont pas exposés.
- Génération du rapport dans le délai cible.

## Critères de réussite

- Événements visibles dans Grafana dans le délai cible.
- Dashboard compréhensible sans manipulation complexe.
- Données sensibles correctement masquées.
- Dashboard et datasource reproductibles depuis Git.
- Rapport journalier généré automatiquement.

## Hors périmètre

- Modèle SQL complet.
- Parsing Cowrie.
- Enrichissement VirusTotal / AbuseIPDB.
- Réseau / firewall.
- Docker Compose global.
