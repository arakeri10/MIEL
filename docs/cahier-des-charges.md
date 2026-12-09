# MIEL — Cahier des charges

**Malware Information Extraction and Logging system**
*Architecture honeypot et pipeline automatisé d'extraction, d'enrichissement et de visualisation
de Cyber Threat Intelligence (CTI)*

> Version 1.4 (édition allégée) — Projet PPE, ECE Paris 2026-2027.
> Ce fichier est la version Markdown du cahier des charges, destinée au dépôt et à l'assistant.
> **Il fait foi** en cas de contradiction avec les autres documents du projet.
> La figure 1 (architecture logique) n'est pas reproduite ici : voir `docs/architecture.md`
> ou la version .docx d'origine.

---

## 1. Présentation du projet

### 1.1 Contexte et problématique

Dans un SOC, les analystes s'appuient sur la Threat Intelligence, et en particulier sur les **indicateurs de compromission (IoCs)** — adresses IP, URL, empreintes de fichiers, identifiants utilisés par les attaquants — pour anticiper et bloquer les menaces. Leur collecte manuelle est fastidieuse et incomplète. Un **honeypot** (système leurre exposé dans un environnement isolé) fournit des données réelles et fraîches sur les attaques ; le défi est d'automatiser la chaîne qui transforme ces données brutes en information qualifiée, enrichie et directement exploitable.

*Problématique : comment transformer automatiquement, et en quasi temps réel, les tentatives d'intrusion capturées par un honeypot en IoCs structurés, enrichis et visualisables, exploitables par un analyste SOC ?*

### 1.2 Objectifs

Concevoir et réaliser un système démontrable qui capture des attaques réelles via un honeypot SSH/Telnet, en extrait automatiquement les observables, les enrichit à l'aide de sources de réputation externes, les qualifie en IoCs et les restitue en temps réel dans un dashboard et un rapport journalier.

| **Objectif**                                 | **Cible**                                                                                                                                                                                                                                         | **Échéance**                        |
|----------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------|
| **Enrichissement automatique**               | Objectif du sujet : « enrichissement automatique de 100 % des IoCs capturés ». Mesure : 100 % des observables éligibles (IP, URL, hash) traités automatiquement — résultat ou état final tracé — en moins de 24 h pour la volumétrie de référence | Décembre 2026                       |
| **Latence**                                  | Événement en base ≤ 10 s et visible dans Grafana ≤ 30 s ; enrichissement ≤ 60 s lorsque le quota le permet, sinon file d'attente                                                                                                                  | Décembre 2026                       |
| **Rapport journalier**                       | Génération automatique en moins d'une minute                                                                                                                                                                                                      | Décembre 2026                       |
| **Démonstration live**                       | Tentative SSH capturée en direct, enrichie et affichée sur le dashboard, après au moins deux semaines de fonctionnement continu                                                                                                                   | Soutenance finale, 17 décembre 2026 |
| **Soutenance état de l'art et architecture** | État de l'art et architecture technique présentés ; cahier des charges et dossier d'architecture validés                                                                                                                                          | 1er octobre 2026                    |
| **Soutenance prototype**                     | Chaîne complète démontrable : capture, enrichissement, qualification, dashboard temps réel                                                                                                                                                        | 12 novembre 2026                    |

### 1.3 Périmètre

**Phase 1 (année en cours)** : déploiement sécurisé de Cowrie, pipeline Python d'extraction et d'enrichissement (AbuseIPDB, VirusTotal), stockage PostgreSQL, dashboard Grafana, rapport journalier, démonstration live.

**Phase 2 (évolution envisagée l'année suivante, chapitre 10)** : honeypot multi-protocoles Dionaea, attribution automatique des attaques, intégration MISP et export STIX/TAXII.

**Hors périmètre** : riposte ou interaction offensive avec les attaquants, analyse dynamique (sandboxing) des malwares, services payants, intégration dans un SOC de production.

## 2. Solution proposée

### 2.1 Architecture

<img src="media/b0eb4f889f5948208c95d7b71813e121dd639543.png" style="width:6.25in;height:3.22917in" />

*Figure 1 — Architecture logique de la phase 1*

Chaîne de traitement : Cowrie expose des services SSH et Telnet leurres et journalise chaque session en JSON ; un service Python persistant lit ces journaux en continu, en extrait les observables (IP, URL, empreintes) et les artefacts comportementaux, les enrichit via AbuseIPDB et VirusTotal, les qualifie en IoCs et les écrit dans PostgreSQL ; Grafana affiche un dashboard en temps réel et un script planifié produit le rapport journalier.

Deux zones logiques sont séparées : la **zone exposée (DMZ)**, réduite à Cowrie et à la quarantaine des payloads et considérée comme potentiellement compromise, et la **zone d'analyse** (pipeline, base, Grafana, reporting). Sur le prototype, elles tournent sur le même Raspberry Pi 5 dans des conteneurs et réseaux Docker distincts ; le seul flux entre elles est la lecture des journaux via un volume en lecture seule. Cette isolation est logique, non physique (même noyau) : le risque est accepté pour le prototype et réduit par le durcissement des conteneurs et une reconstruction rapide.

### 2.2 Composants

| **Composant**                | **Rôle**                                                                                                     | **Technologie retenue**                                                                                      |
|------------------------------|--------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| **Honeypot**                 | Services SSH (22) et Telnet (23) leurres, journaux JSON, capture des payloads                                | Cowrie (open source)                                                                                         |
| **Hébergement et isolation** | Machine dédiée, zone exposée et zone d'analyse séparées, exposition par redirection des seuls ports 22 et 23 | Raspberry Pi 5 (8 Go) sous Ubuntu Server 24.04 LTS arm64, VLAN dédié, Docker Compose, pare-feu ; repli : VPS |
| **Pipeline**                 | Extraction, normalisation, enrichissement, qualification, écriture en base                                   | Service Python 3 persistant (conteneur avec redémarrage automatique)                                         |
| **Enrichissement**           | Réputation d'IP, géolocalisation, analyse de fichiers et d'URL par empreinte                                 | AbuseIPDB API v2 et VirusTotal API v3, comptes gratuits à quotas journaliers limités                         |
| **Stockage**                 | Sessions, observables, enrichissements, IoCs qualifiés                                                       | PostgreSQL                                                                                                   |
| **Restitution**              | Dashboard temps réel et rapport journalier                                                                   | Grafana ; script Python lancé par timer systemd ou cron                                                      |

## 3. Exigences fonctionnelles

Exigences formulées indépendamment des outils retenus (chapitre 2), donc valables aussi pour les sources ajoutées en phase 2 ; les cibles chiffrées et les limites externes figurent en 1.2, au chapitre 5 et au chapitre 8. Priorités : **O** = obligatoire, **S** = souhaitable, **F** = facultatif.

| **Réf.**  | **Exigence**                                                                                                                                                                                                                                                                          | **Priorité** |
|-----------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| **EF-01** | **Collecte.** Le système expose sur Internet des services leurres (SSH et Telnet en phase 1) et journalise de manière structurée l'intégralité des interactions des attaquants : origine, horodatage, authentifications tentées, commandes exécutées, fichiers déposés.               | O            |
| **EF-02** | **Extraction.** Le système extrait automatiquement et en continu, à partir des journaux, les observables (adresses, URL, empreintes de fichiers) et les artefacts comportementaux, les normalise et les déduplique, sans perte ni retraitement d'événement.                           | O            |
| **EF-03** | **Enrichissement.** Le système contextualise automatiquement chaque observable éligible à l'aide de sources de réputation externes (réputation, géolocalisation, détections), sans intervention manuelle.                                                                             | O            |
| **EF-04** | **Traitement des fichiers capturés.** Les fichiers déposés par les attaquants sont conservés en quarantaine, jamais exécutés et analysés uniquement par leur empreinte ; toute transmission à un tiers est désactivée par défaut.                                                     | O            |
| **EF-05** | **Gestion des sources externes.** Le système respecte les limites des services tiers (cache, priorisation, file d'attente, réessais) et trace pour chaque observable l'état de son traitement jusqu'à un état final.                                                                  | O            |
| **EF-06** | **Qualification.** Le système qualifie chaque observable enrichi en IoC (malveillant, suspect ou inconnu) selon des règles explicites, configurables, versionnées et dont chaque décision est explicable.                                                                             | O            |
| **EF-07** | **Stockage.** Le système conserve l'ensemble des données collectées, enrichies et qualifiées dans une base structurée, documentée et horodatée, permettant les analyses historiques et les exports.                                                                                   | O            |
| **EF-08** | **Visualisation.** Le système fournit un tableau de bord actualisé en quasi temps réel présentant l'activité d'attaque, les IoCs qualifiés et l'état du traitement, sans exposer de données sensibles (mots de passe masqués ou agrégés, vue détaillée réservée aux administrateurs). | O            |
| **EF-09** | **Reporting.** Le système génère automatiquement, chaque jour et à la demande, un rapport de synthèse archivé : volumes, nouveaux IoCs, principaux attaquants, malwares détectés, état de la file de traitement, évolution par rapport à la veille.                                   | O            |
| **EF-10** | **Démonstration et exploitation.** Le système est démontrable de bout en bout selon un scénario reproductible et livré avec sa documentation d'installation, de démonstration et de reprise.                                                                                          | O            |
| **EF-11** | Représentation cartographique des origines d'attaque, export des IoCs dans des formats standard, personnalisation du leurre, tests automatisés des composants critiques.                                                                                                              | S            |
| **EF-12** | Alertes sur seuils et diffusion automatique du rapport journalier.                                                                                                                                                                                                                    | F            |

## 4. Exigences non fonctionnelles

Mêmes principes qu'au chapitre 3 : qualités attendues du système, indépendamment des outils ; les valeurs cibles et les limites externes figurent en 1.2, au chapitre 5 et au chapitre 8.

| **Réf.**   | **Exigence**                                                                                                                                                                                                                                                                                                                                                                                   | **Priorité** |
|------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| **ENF-01** | **Isolation.** La zone exposée est isolée du réseau local et de la zone d'analyse ; seuls les services leurres sont accessibles depuis Internet ; les échanges entre zones sont unidirectionnels (journaux en lecture seule), aucune connexion n'est initiée depuis la zone exposée et les flux sortants sont filtrés pour interdire tout rebond.                                              | O            |
| **ENF-02** | **Sécurité des composants.** Chaque composant s'exécute avec le minimum de privilèges dans un environnement cloisonné ; les interfaces d'administration, le tableau de bord et la base ne sont pas exposés publiquement et exigent une authentification avec des rôles distincts ; les secrets sont gérés hors du code ; l'hôte est maintenu à jour, sauvegardé et reconstructible rapidement. | O            |
| **ENF-03** | **Performance.** Les latences de collecte, d'affichage, d'enrichissement et de génération du rapport respectent les cibles du 1.2 ; l'usage des services externes reste dans leurs limites sans bloquer le traitement ; la consommation de ressources est compatible avec la plateforme d'hébergement retenue en fonctionnement continu.                                                       | O            |
| **ENF-04** | **Fiabilité.** Les services démarrent automatiquement et redémarrent après incident ; le traitement est idempotent et reprend sans perte ni doublon ; le système fonctionne en continu sur la durée requise avant la démonstration.                                                                                                                                                            | O            |
| **ENF-05** | **Maintenabilité et évolutivité.** Le code est versionné, modulaire, documenté et conforme aux conventions du langage ; la configuration (accès, seuils, intervalles, durées de conservation) est externalisée ; une source de collecte ou d'enrichissement, ou une destination de partage, peut être ajoutée sans refonte.                                                                    | O            |
| **ENF-06** | **Déploiement et portabilité.** Le déploiement est reproductible à partir de fichiers versionnés et portable vers un hébergement de repli.                                                                                                                                                                                                                                                     | S            |
| **ENF-07** | **Conformité et éthique.** Les données à caractère personnel sont traitées conformément au RGPD (finalité limitée, durée de conservation définie et purge automatique, aucune diffusion nominative) ; les conditions d'utilisation des services tiers sont respectées ; le système reste strictement passif vis-à-vis des attaquants.                                                          | O            |

## 5. Contraintes

- **Techniques** : logiciels open source et APIs gratuites uniquement ; Python 3, PostgreSQL, Grafana, Docker Compose ; hébergement sur le Raspberry Pi 5 (8 Go, Ubuntu Server 24.04 LTS arm64, carte SD), placé dans un VLAN dédié derrière un double NAT, avec redirection des seuls ports 22 et 23 et administration SSH sur un port dédié ; accès au dashboard réservé au VLAN de l'équipe via VPN ; quotas gratuits à respecter (VirusTotal : 4 requêtes par minute et 500 par jour ; AbuseIPDB : 1 000 par jour ; valeurs à vérifier avant la recette), imposant cache et priorisation.

- **Organisationnelles** : équipe étudiante, semestre 7, une séance d'autonomie par semaine le jeudi avec rendez-vous mentor ; trois soutenances : état de l'art et architecture le 1er octobre, prototype le 12 novembre, soutenance finale le 17 décembre 2026. Aucune séance PPE encadrée pendant les vacances de la Toussaint (semaine du 19 octobre) ni du 16 au 30 novembre : le travail reste possible sur cette dernière période mais à capacité réduite (TP à rendre et examens), elle n'est donc pas comptée pour du développement structurant. Le système doit être fonctionnellement complet à la soutenance prototype ; la semaine du 7 décembre est une semaine d'autonomie complète de finalisation.

- **Budgétaires** : budget nul ou marginal (matériel existant, comptes gratuits) ; VPS de repli à quelques euros par mois au maximum.

- **Réglementaires et éthiques** : le honeypot ne doit ni inciter à commettre une infraction ni servir de rebond ; journaux bruts conservés pendant la durée du projet puis purgés au plus tard 90 jours après la soutenance (IoCs et statistiques agrégées conservables pour la phase 2) ; identifiants et mots de passe capturés jamais réutilisés ; échantillons de malware conservés en quarantaine et partagés uniquement via des plateformes prévues à cet effet.

## 6. Livrables

| **Réf.** | **Livrable**                                                                                                                                                                               | **Échéance**     |
|----------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------|
| **L1**   | Cahier des charges validé par l'encadrant                                                                                                                                                  | 1er octobre 2026 |
| **L2**   | État de l'art : honeypots, CTI et IoCs, services d'enrichissement, visualisation, positionnement de MIEL                                                                                   | 1er octobre 2026 |
| **L3**   | Dossier d'architecture technique (zones, flux, choix justifiés, limites de l'isolation, pare-feu, schéma de données) et support de soutenance                                              | 1er octobre 2026 |
| **L4**   | Honeypot opérationnel et MVP de bout en bout (Cowrie → Python → PostgreSQL → Grafana)                                                                                                      | 15 octobre 2026  |
| **L5**   | Pipeline d'enrichissement et de qualification (dépôt Git, Docker Compose, README, tests), base de données et dashboard ; dossier d'architecture complété (volumétrie de référence, seuils) | 12 novembre 2026 |
| **L6**   | Prototype démontrable et support de soutenance prototype                                                                                                                                   | 12 novembre 2026 |
| **L7**   | Rapport journalier, documentation d'exploitation (installation, démonstration, reprise)                                                                                                    | 11 décembre 2026 |
| **L8**   | Rapport final, support de présentation et démonstration live                                                                                                                               | 17 décembre 2026 |

## 7. Planning prévisionnel

Le planning suit le calendrier du semestre 7 : séances d'autonomie le jeudi et trois soutenances. Deux périodes sont sans séance encadrée (Toussaint, puis du 16 au 30 novembre) ; le travail reste possible sur la seconde mais à capacité réduite (TP et examens), elle sert donc de marge et non de plan. Contrainte structurante : **le système doit être fonctionnellement complet à la soutenance prototype du 12 novembre**, cinq séances encadrées seulement séparant les deux premières soutenances. La semaine du 7 décembre est consacrée à la finalisation.

| **Période**                                              | **Activités principales**                                                                                                                                                                                                                  | **Jalon**                                                                                                      |
|----------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------|
| **17 et 24 septembre**                                   | Cadrage, cahier des charges, état de l'art, dossier d'architecture et support de soutenance ; en parallèle, comptes API, préparation du Raspberry Pi, du VLAN et de la redirection de ports, installation de Cowrie et premières captures. | J1 — 1er octobre : soutenance état de l'art et architecture ; cahier des charges et architecture validés       |
| **8 et 15 octobre**                                      | Durcissement et tests d'isolation ; schéma de données ; service d'extraction des observables ; écriture en PostgreSQL ; premier dashboard : flux minimal de bout en bout, sans enrichissement ; mesure de la volumétrie de référence.      | J2 — 15 octobre : MVP de bout en bout démontrable                                                              |
| **29 octobre, 5 novembre (pas de séance le 22 octobre)** | Enrichissement AbuseIPDB et VirusTotal, cache, états et file d'attente, règles de qualification versionnées, enrichissement du dashboard, masquage des mots de passe.                                                                      | J3 — 5 novembre : enrichissement automatique et qualification en place                                         |
| **12 novembre**                                          | Répétition et présentation du prototype : chaîne complète capture → enrichissement → qualification → dashboard.                                                                                                                            | J4 — 12 novembre : soutenance prototype                                                                        |
| **16 au 30 novembre (capacité réduite : TP et examens)** | Période tampon : corrections, dette technique, rédaction, collecte en continu. Aucun développement structurant planifié.                                                                                                                   | Aucun jalon — marge                                                                                            |
| **Semaine du 7 décembre (autonomie complète)**           | Rapport journalier, tests de bout en bout et mesures de latence, documentation, répétition de la démonstration, rapport final.                                                                                                             | J5 — 11 décembre : critères d'acceptation validés ; J6 — 17 décembre : soutenance finale et démonstration live |

## 8. Critères d'acceptation

| **Critère**                        | **Cible**                                                                                                                                              | **Vérification**                                            |
|------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------|
| **Enrichissement**                 | 100 % des observables éligibles ont un état final ou un état temporaire de moins de 24 h ; dépassements de quota mesurés                               | Requête de contrôle sur la base, rapport journalier         |
| **Latences**                       | Événement en base ≤ 10 s, dans Grafana ≤ 30 s ; enrichissement ≤ 60 s quota disponible                                                                 | Tests chronométrés lors de la démonstration                 |
| **Rapport journalier**             | Génération en moins de 60 s sur au moins 7 jours de données                                                                                            | Chronométrage                                               |
| **Fiabilité**                      | Fonctionnement continu ≥ 2 semaines avant la démonstration ; reprise sans perte ni doublon ; quotas du chapitre 5 respectés sans blocage du traitement | Journaux du pipeline, test d'arrêt et de reprise            |
| **Qualification**                  | Pour tout IoC, la règle appliquée et les valeurs d'enrichissement sont identifiables                                                                   | Vérification sur un échantillon                             |
| **Isolation**                      | Aucune connexion possible depuis la zone exposée vers la zone d'analyse ou le LAN ; seuls les ports 22 et 23 exposés ; aucun payload exécuté           | Scans de ports internes et externes, revue de configuration |
| **Démonstration et documentation** | Scénario EF-10 réussi devant le jury ; système redéployable par une personne extérieure à partir de la documentation                                   | Recette en conditions réelles, revue par l'encadrant        |

## 9. Principaux risques

| **Risque**                                                                                                                                    | **Prob.** | **Impact** | **Mesures**                                                                                                                                                                                   |
|-----------------------------------------------------------------------------------------------------------------------------------------------|-----------|------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Dépassement des quotas des APIs gratuites**                                                                                                 | Élevée    | Moyen      | Cache, déduplication, politique d'enrichissement et file de priorité, réserve de quota pour la démonstration                                                                                  |
| **Compromission du conteneur Cowrie ou de l'hôte (même noyau)**                                                                               | Faible    | Élevé      | Isolation VLAN/DMZ et réseaux distincts, filtrage sortant, durcissement des conteneurs, reconstruction rapide                                                                                 |
| **Exposition impossible (double NAT) ou trop peu d'attaques capturées**                                                                       | Moyenne   | Élevé      | Test de la redirection dès septembre, mise en ligne précoce, exposition SSH et Telnet, repli VPS                                                                                              |
| **Calendrier resserré : cinq séances encadrées entre les deux premières soutenances, puis trois semaines à capacité réduite (TP et examens)** | Élevée    | Élevé      | Système complet visé au 12 novembre, MVP dès la mi-octobre, priorisation O/S/F, répartition des tâches, travail hors séance ; les semaines du 16 au 30 novembre servent de marge, pas de plan |
| **Données sensibles (adresses IP, mots de passe tentés) et RGPD**                                                                             | Faible    | Élevé      | Dashboard non public, masquage, durée de conservation et purge, absence de diffusion nominative                                                                                               |

## 10. Évolutions prévues — phase 2

- **Collecte** : déploiement de Dionaea (SMB, HTTP, FTP…) comme nouvelle source du pipeline.

- **Analyse comportementale** : attribution automatique de 90 % des événements à une catégorie d'attaque (scan, force brute, exploitation).

- **Partage** : centralisation des IoCs dans une instance MISP et export STIX 2.1 / TAXII vers des plateformes externes.

## 11. Glossaire

| **Terme**                                        | **Définition**                                                                                                                                                                                                                                                                 |
|--------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **CTI / observable / IoC**                       | Renseignement sur les menaces. Observable : donnée brute d'un événement (IP, URL, empreinte), qui devient un IoC (indicateur de compromission) une fois enrichi et qualifié comme malveillant. Artefact comportemental : identifiant, mot de passe ou commande de l'attaquant. |
| **Honeypot / Cowrie / Dionaea**                  | Système leurre destiné à observer les attaquants ; Cowrie simule SSH et Telnet, Dionaea SMB, HTTP et FTP.                                                                                                                                                                      |
| **AbuseIPDB / VirusTotal ; MISP / STIX / TAXII** | Services de réputation et d'analyse interrogés par API ; plateforme et standards d'échange de la CTI (phase 2).                                                                                                                                                                |
