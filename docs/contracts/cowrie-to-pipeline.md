# Contrat d'interface — Cowrie → Pipeline MIEL

**Version :** 0.1  
**Responsables :** Honeypot/Réseau ↔ Pipeline/Extraction  
**Objectif :** définir ce que Cowrie fournit au pipeline et comment le pipeline le consomme.

---

## 1. Principe

Cowrie est la **source de télémétrie**.  
Le pipeline MIEL lit les événements produits par Cowrie sans modifier ses fichiers.

Flux logique :

```text
Cowrie
  ↓
cowrie.json
  ↓ lecture seule
Pipeline MIEL
```

Le pipeline ne dépend pas de l'interface graphique de Cowrie et ne doit pas modifier sa configuration à l'exécution.

---

## 2. Support d'échange

### Format

- Format : **JSON Lines**
- Un événement JSON par ligne
- Encodage : UTF-8
- Source : fichier `cowrie.json`
- Chemin : configurable via variable d'environnement

```text
COWRIE_LOG_PATH
```

Exemple :

```env
COWRIE_LOG_PATH=/data/cowrie/cowrie.json
```

### Accès

Le fichier est monté dans le conteneur du pipeline en **lecture seule**.

Exemple conceptuel :

```text
Cowrie écrit → volume logs
Pipeline lit ← volume logs en read-only
```

---

## 3. Champs minimaux attendus

Le pipeline doit accepter les événements Cowrie contenant au minimum les champs utiles suivants lorsqu'ils sont disponibles :

| Champ | Type | Utilisation |
|---|---|---|
| `eventid` | chaîne | type d'événement Cowrie |
| `timestamp` | date ISO 8601 | horodatage |
| `session` | chaîne | rattachement à une session |
| `src_ip` | chaîne | IP source |
| `src_port` | entier | port source |
| `dst_ip` | chaîne | IP destination, si disponible |
| `dst_port` | entier | port destination, si disponible |
| `username` | chaîne | identifiant tenté, si applicable |
| `password` | chaîne | mot de passe tenté, si applicable |
| `input` | chaîne | commande saisie, si applicable |

Le pipeline doit tolérer l'absence de champs optionnels.

---

## 4. Événements à prendre en charge en priorité

Le MVP doit au minimum gérer les familles d'événements suivantes :

```text
connexion de session
tentative de login
login réussi
commande saisie
téléchargement de fichier
fin de session
```

Les identifiants exacts `eventid` pris en charge doivent être listés dans les tests du pipeline.

---

## 5. Données à extraire

À partir des événements Cowrie, le pipeline produit :

### Événements

- connexion ;
- authentification ;
- commande ;
- téléchargement ;
- fin de session.

### Observables

- adresse IP ;
- URL détectée dans une commande ou un événement ;
- SHA-256 d'un payload capturé.

### Artefacts comportementaux

- nom d'utilisateur ;
- mot de passe tenté ;
- commande ;
- chemin de fichier ;
- outil ou méthode de téléchargement si identifiable.

---

## 6. Payloads

Les payloads téléchargés par Cowrie sont conservés dans une **zone de quarantaine**.

Règles :

- jamais exécutés ;
- accès restreint ;
- SHA-256 calculé ;
- le pipeline manipule prioritairement le hash et les métadonnées ;
- aucun upload automatique du fichier vers un service externe sans décision explicite du projet.

Chemin configurable :

```text
COWRIE_DOWNLOAD_PATH
```

---

## 7. Lecture incrémentale

Le pipeline doit :

- mémoriser sa position de lecture ;
- reprendre après redémarrage ;
- ne pas retraiter les lignes déjà validées ;
- détecter un fichier tronqué ou remplacé ;
- journaliser les lignes invalides sans arrêter tout le service.

La stratégie exacte de checkpoint est du ressort du responsable Pipeline.

---

## 8. Idempotence

Un même événement Cowrie ne doit pas produire plusieurs enregistrements fonctionnels après redémarrage.

Le pipeline doit générer ou conserver un identifiant stable permettant de détecter les doublons.

Nom logique recommandé :

```text
event_uid
```

Le calcul exact est défini par le responsable Pipeline avec le responsable BDD.

---

## 9. Gestion des erreurs

Si une ligne JSON est invalide :

```text
1. journaliser l'erreur ;
2. conserver le contexte nécessaire au diagnostic ;
3. passer à la ligne suivante ;
4. ne pas arrêter tout le pipeline.
```

Aucune donnée sensible ne doit être affichée inutilement dans les logs techniques.

---

## 10. Jeu de données de test

Le responsable Cowrie fournit au responsable Pipeline un petit jeu de logs anonymisés couvrant au minimum :

- connexion ;
- login échoué ;
- login réussi ;
- commande ;
- URL dans une commande ;
- téléchargement ;
- fin de session.

Emplacement :

```text
pipeline/tests/fixtures/cowrie/
```

---

## 11. Critères d'acceptation

Le contrat est respecté si :

- Cowrie écrit les événements attendus ;
- le pipeline peut lire le fichier sans droit d'écriture ;
- un nouvel événement est détecté sans retraitement des anciens ;
- une IP, une URL et un SHA-256 peuvent être extraits ;
- le pipeline reprend correctement après redémarrage ;
- une ligne corrompue ne bloque pas le traitement global.

---

## 12. Hors contrat

Ce document ne définit pas :

- le NAT ;
- le VLAN / la DMZ ;
- les règles de pare-feu ;
- l'enrichissement VirusTotal / AbuseIPDB ;
- le schéma SQL détaillé ;
- les dashboards Grafana.
