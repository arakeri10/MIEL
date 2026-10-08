# Contrat d'interface — PostgreSQL → Grafana

**Version :** 0.1  
**Responsables :** Base de données ↔ Grafana/Reporting  
**Objectif :** fournir à Grafana une interface de lecture stable, sûre et suffisamment performante.

---

## 1. Principe

Grafana est un **consommateur en lecture seule** de PostgreSQL.

```text
PostgreSQL
    ↓ SELECT uniquement
Grafana
```

Grafana ne doit jamais créer, modifier ou supprimer les données métier de MIEL.

---

## 2. Compte PostgreSQL dédié

Grafana utilise un utilisateur spécifique.

Exemple :

```text
miel_grafana
```

Droits autorisés :

```text
CONNECT
USAGE
SELECT
```

Droits interdits :

```text
INSERT
UPDATE
DELETE
DROP
ALTER
CREATE
```

---

## 3. Interface stable

Pour éviter que chaque évolution du schéma casse les dashboards, l'interface recommandée entre la BDD et Grafana repose sur des **vues SQL stables**.

Vues proposées pour le MVP :

```text
grafana_attack_events
grafana_source_ips
grafana_iocs
grafana_enrichment_status
grafana_credentials_stats
grafana_commands_stats
```

Le responsable BDD peut changer les tables internes tant que ces vues restent compatibles.

---

## 4. Vue `grafana_attack_events`

Objectif : timeline et volume d'attaques.

Colonnes minimales :

| Colonne | Type logique |
|---|---|
| `time` | timestamp |
| `event_type` | texte |
| `session_id` | texte |
| `src_ip` | texte |
| `dst_port` | entier |

Exemple de besoin Grafana :

```text
nombre d'événements par minute / heure / jour
```

---

## 5. Vue `grafana_source_ips`

Objectif : top IP et activité observée.

Colonnes minimales :

```text
src_ip
first_seen
last_seen
event_count
session_count
classification
abuseipdb_score
virustotal_detections
country_code   -- optionnel
```

`country_code` n'est présent que si une source d'enrichissement fiable le fournit.

---

## 6. Vue `grafana_iocs`

Objectif : afficher les IoCs les plus récents.

Colonnes minimales :

```text
ioc_id
observable_type
observable_value
classification
confidence
rule_id
rule_version
first_seen
last_seen
qualified_at
```

---

## 7. Vue `grafana_enrichment_status`

Objectif : suivre la santé du pipeline CTI.

Colonnes minimales :

```text
provider
status
count
oldest_pending_at
```

États attendus :

```text
pending
enriched
not_found
quota_reached
error
```

Cette vue doit permettre d'identifier rapidement une accumulation de données en attente.

---

## 8. Vue `grafana_credentials_stats`

Objectif : statistiques sur les identifiants tentés.

Colonnes minimales :

```text
username
attempt_count
first_seen
last_seen
```

### Mot de passe

Les mots de passe complets ne doivent pas être exposés dans une vue Grafana générale.

Si des statistiques de mots de passe sont nécessaires, utiliser de préférence :

```text
valeur masquée
catégorie
longueur
fréquence
```

plutôt que le secret brut.

---

## 9. Vue `grafana_commands_stats`

Objectif : commandes observées les plus fréquentes.

Colonnes minimales :

```text
command
count
first_seen
last_seen
```

Une commande très longue peut être tronquée pour l'affichage, tout en conservant la donnée brute dans la base si nécessaire.

---

## 10. Rafraîchissement

Le dashboard doit pouvoir être actualisé automatiquement.

Objectif du projet :

```text
un événement stocké
→ visible dans Grafana en quasi temps réel
```

Le responsable Grafana définit la fréquence de refresh compatible avec les performances du Raspberry Pi.

---

## 11. Provisioning

La datasource PostgreSQL et les dashboards doivent être versionnables.

Arborescence :

```text
grafana/
├── provisioning/
│   ├── datasources/
│   └── dashboards/
└── dashboards/
```

Le responsable DevOps monte ces fichiers dans le conteneur.

La configuration manuelle dans l'interface Grafana ne doit pas être la seule source de configuration.

---

## 12. Performance

Les requêtes Grafana doivent :

- exploiter les index utiles ;
- éviter les scans complets inutiles ;
- filtrer par période ;
- limiter le nombre de lignes ;
- utiliser des agrégations SQL lorsque pertinent.

Le responsable BDD et le responsable Grafana valident ensemble les requêtes les plus coûteuses.

---

## 13. Sécurité

- Grafana n'est pas exposé publiquement sur Internet.
- Le compte BDD Grafana est read-only.
- Aucun secret API n'est exposé dans une requête ou un dashboard.
- Les mots de passe capturés sont masqués ou agrégés.
- Les données brutes sensibles restent hors des dashboards standards.

---

## 14. Tests d'acceptation

Le contrat est valide si Grafana peut afficher :

- timeline des événements ;
- top IP sources ;
- derniers IoCs ;
- statut des enrichissements ;
- top usernames ;
- top commandes ;

sans droit d'écriture sur PostgreSQL.

Tester également :

- base vide ;
- données récentes ;
- période de plusieurs jours ;
- gros volume ;
- redémarrage Grafana ;
- redémarrage PostgreSQL.
