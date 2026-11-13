# MIEL — Responsable DevOps & Intégration

## Mission

Garantir que les composants développés par l’équipe peuvent être **déployés, configurés, démarrés, supervisés et testés ensemble de manière reproductible** sur l’environnement cible.

Le rôle DevOps / Intégration ne définit pas la politique réseau : VLAN, NAT, DMZ, routage et règles de pare-feu relèvent du responsable Réseau. Le rôle DevOps implémente dans l’environnement de déploiement les besoins définis par les responsables techniques.

## Responsabilités

### Docker / Orchestration
- Maintenir le `compose.yaml`.
- Intégrer Cowrie, pipeline Python, PostgreSQL et Grafana.
- Définir les dépendances de démarrage.
- Ajouter les healthchecks.
- Configurer les restart policies.
- Gérer les volumes persistants.

### Configuration
- Maintenir `.env.example`.
- Documenter toutes les variables.
- Ne jamais versionner de vrais secrets.
- Centraliser les paramètres de déploiement.

### Intégration
- Définir les contrats d’intégration avec chaque responsable.
- Vérifier que les composants s’exécutent ensemble.
- Maintenir les tests end-to-end.
- Préparer des mocks temporaires lorsque les composants réels ne sont pas encore disponibles.

### CI
Mettre en place progressivement une CI GitHub :
- validation du projet Python ;
- tests unitaires ;
- validation Docker Compose ;
- build des images ;
- tests d’intégration si possible.

### Exploitation
- Scripts de démarrage / arrêt.
- Scripts de backup / restore.
- Procédure d’installation.
- Procédure de mise à jour.
- Procédure de diagnostic.
- Procédure de reconstruction du Raspberry Pi.

## Fichiers principalement maintenus

```text
compose.yaml
.env.example
.gitignore

deploy/
├── scripts/
├── backup/
└── systemd/

.github/
└── workflows/

tests/
└── integration/

docs/
├── contracts/
└── runbooks/
```

## Contrats attendus des autres responsables

### Cowrie / Réseau
Doit fournir :
- ports utilisés ;
- volumes ;
- chemins des logs ;
- configuration ;
- politique de flux à implémenter.

### Pipeline
Doit fournir :
- commande de démarrage ;
- dépendances ;
- variables d’environnement ;
- healthcheck ;
- chemins d’entrée / sortie.

### CTI
Doit fournir :
- variables de secrets ;
- timeouts ;
- dépendances Python ;
- comportement attendu si API indisponible.

### BDD
Doit fournir :
- nom de la base ;
- scripts de migration ;
- scripts d’initialisation ;
- stratégie de sauvegarde.

### Grafana
Doit fournir :
- datasource ;
- dashboards versionnés ;
- fichiers de provisioning.

## Répartition claire Réseau / DevOps

### Responsable Réseau décide
- VLAN / DMZ ;
- NAT ;
- redirections de ports ;
- politique de pare-feu ;
- flux autorisés ;
- sécurité réseau.

### Responsable DevOps implémente / automatise
- conteneurs ;
- réseaux Docker demandés ;
- variables ;
- volumes ;
- dépendances ;
- healthchecks ;
- démarrage ;
- reprise ;
- déploiement.

## Tests d’intégration

Scénario minimal :

```text
attaque SSH
   ↓
Cowrie capture
   ↓
pipeline lit l’événement
   ↓
PostgreSQL stocke
   ↓
Grafana affiche
```

Scénarios de résilience :
- redémarrage du pipeline ;
- redémarrage PostgreSQL ;
- redémarrage Grafana ;
- reboot de l’hôte ;
- API externe indisponible ;
- secret absent ;
- volume persistant conservé.

## Critères de réussite

À terme, l’environnement doit pouvoir être lancé de manière reproductible :

```bash
git clone <repo>
cp .env.example .env
# renseigner les secrets
docker compose up -d
```

Puis :
- les services démarrent ;
- leurs healthchecks deviennent valides ;
- les données persistent ;
- le pipeline rejoint PostgreSQL ;
- Grafana accède aux données ;
- les logs permettent de diagnostiquer un incident.

## Hors périmètre

- Choix du VLAN ou des règles firewall.
- Développement fonctionnel du parser.
- Définition du modèle SQL.
- Définition des règles CTI.
- Création fonctionnelle du dashboard.

Le rôle DevOps assure leur **intégration et leur exécution**, pas leur conception métier.
