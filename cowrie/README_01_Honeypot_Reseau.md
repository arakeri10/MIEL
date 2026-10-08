# MIEL — Responsable Honeypot & Réseau

## Mission

Mettre en place la **zone exposée** du projet MIEL et garantir que le honeypot Cowrie est accessible depuis Internet tout en restant isolé du réseau interne.

Le rôle couvre **Cowrie, l’exposition réseau et la politique de flux**. Il ne couvre pas l’orchestration Docker globale du projet, qui relève du responsable DevOps / Intégration.

## Responsabilités

### Honeypot Cowrie
- Installer et configurer Cowrie.
- Activer les services leurres SSH et Telnet.
- Produire des journaux structurés `cowrie.json`.
- Configurer le faux système de fichiers, la bannière et le nom d’hôte.
- Vérifier la capture des commandes, identifiants, sessions et téléchargements.
- Conserver les payloads capturés en quarantaine sans jamais les exécuter.
- Calculer ou rendre disponible leur empreinte SHA-256.

### Réseau
- Définir l’architecture réseau de la zone exposée.
- Configurer ou documenter le VLAN / la DMZ.
- Configurer le NAT et les redirections des ports 22 et 23.
- Définir les règles de pare-feu.
- Empêcher Cowrie d’être utilisé comme point de rebond.
- Définir quels flux sont autorisés entre zone exposée, zone d’analyse et réseau local.
- Fournir la matrice des flux au responsable DevOps pour implémentation côté Docker.

## Entrées

- Raspberry Pi / hôte Linux.
- Accès à la box / routeur.
- Contraintes réseau du projet.
- Politique de sécurité définie par l’équipe.

## Sorties attendues

- Cowrie opérationnel.
- Fichier `cowrie.json` exploitable par le pipeline.
- Répertoire de quarantaine des payloads.
- Documentation des ports et flux.
- Schéma réseau.
- Matrice des flux.
- Procédure de test d’exposition depuis Internet.

## Interface avec les autres composants

### Vers le pipeline
Le pipeline doit pouvoir accéder en lecture aux événements Cowrie.

**Contrat attendu :**
- format : JSON Lines ;
- chemin des logs documenté ;
- événements horodatés ;
- adresses IP source disponibles ;
- commandes / credentials / URL / fichiers présents lorsque Cowrie les capture.

### Vers DevOps / Intégration
Fournir :
- les ports nécessaires ;
- les volumes Cowrie ;
- les fichiers de configuration ;
- les règles de communication souhaitées ;
- les contraintes d’isolation.

Le responsable DevOps traduit ces règles dans Docker Compose, mais **ne décide pas de la politique réseau**.

## Tests à réaliser

- Connexion SSH externe capturée.
- Tentative Telnet capturée.
- Vérification de la génération de `cowrie.json`.
- Vérification de la capture d’un téléchargement de test.
- Vérification qu’un payload n’est jamais exécuté.
- Scan depuis la zone Cowrie pour vérifier l’absence d’accès au LAN.
- Vérification que seuls les ports prévus sont exposés.

## Critères de réussite

- Cowrie reçoit des connexions depuis Internet.
- Aucun accès non autorisé au LAN n’est possible depuis la zone exposée.
- Les événements nécessaires au pipeline sont bien générés.
- La configuration est documentée et reproductible.

## Hors périmètre

- Développement du pipeline Python.
- Schéma PostgreSQL.
- Dashboards Grafana.
- CI/CD et orchestration générale Docker Compose.
