# Contrat d'interface — Pipeline MIEL → PostgreSQL

**Version :** 0.1  
**Responsables :** Pipeline/Extraction + CTI ↔ Base de données  
**Objectif :** garantir que le pipeline peut persister les données de manière cohérente, idempotente et traçable.

---

## 1. Principe

PostgreSQL est la **source de vérité structurée** de MIEL.

Flux logique :

```text
Cowrie
  ↓
Pipeline
  ↓
PostgreSQL
```

Le pipeline écrit les données.  
Grafana et le reporting les lisent.

---

## 2. Connexion

La connexion est fournie au pipeline via variables d'environnement.

```env
POSTGRES_HOST=postgres
POSTGRES_PORT=5432
POSTGRES_DB=miel
POSTGRES_USER=miel_app
POSTGRES_PASSWORD=...
```

Les secrets réels ne sont jamais versionnés dans Git.

---

## 3. Objets fonctionnels à persister

La base doit pouvoir représenter au minimum :

```text
Session
Event
Observable
BehavioralArtifact
Enrichment
Qualification
IoC
```

Relation logique :

```text
Session
 └── Event
      ├── Observable
      │    ├── Enrichment
      │    └── Qualification / IoC
      └── BehavioralArtifact
```

Le schéma SQL exact appartient au responsable BDD, tant que ce contrat fonctionnel est respecté.

---

## 4. Session

Champs logiques minimaux :

| Champ | Obligatoire | Description |
|---|---:|---|
| `session_id` | oui | identifiant de session |
| `src_ip` | oui | IP source |
| `src_port` | non | port source |
| `dst_port` | non | port ciblé |
| `started_at` | oui | début |
| `ended_at` | non | fin |
| `sensor` | oui | source, ex. `cowrie` |

---

## 5. Event

Champs logiques minimaux :

| Champ | Obligatoire | Description |
|---|---:|---|
| `event_uid` | oui | identifiant stable et unique |
| `session_id` | oui | session associée |
| `event_type` | oui | type normalisé |
| `source_event_type` | oui | `eventid` Cowrie original |
| `occurred_at` | oui | date de l'événement |
| `raw_event` | recommandé | JSON brut ou subset utile |
| `created_at` | oui | date d'insertion |

### Contrainte importante

```text
event_uid doit être UNIQUE
```

Une réinsertion du même événement ne doit pas créer de doublon.

---

## 6. Observable

Types autorisés pour le MVP :

```text
ip
url
sha256
```

Champs logiques :

| Champ | Obligatoire |
|---|---:|
| `observable_id` | oui |
| `type` | oui |
| `value` | oui |
| `normalized_value` | oui |
| `first_seen` | oui |
| `last_seen` | oui |
| `occurrences` | oui |

Contrainte recommandée :

```text
UNIQUE(type, normalized_value)
```

La relation entre un événement et un observable doit rester traçable.

---

## 7. Artefact comportemental

Exemples :

```text
username
password_attempt
command
file_path
```

Champs logiques :

```text
artifact_id
event_uid
type
value
created_at
```

Les données sensibles doivent être protégées dans les vues destinées à Grafana.

---

## 8. Enrichment

Chaque tentative d'enrichissement doit pouvoir être tracée.

Champs logiques :

| Champ | Description |
|---|---|
| `enrichment_id` | identifiant |
| `observable_id` | observable concerné |
| `provider` | `abuseipdb`, `virustotal`, ... |
| `status` | état |
| `requested_at` | début |
| `completed_at` | fin |
| `score` | score si applicable |
| `detections` | nombre si applicable |
| `result_json` | résultat utile / normalisé |
| `error_code` | si erreur |
| `cache_hit` | requête évitée grâce au cache |

États minimaux :

```text
pending
enriched
not_found
quota_reached
error
```

---

## 9. Qualification

Une qualification doit toujours pouvoir être expliquée.

Champs logiques :

```text
qualification_id
observable_id
classification
rule_id
rule_version
reason
qualified_at
```

Valeurs de `classification` :

```text
malicious
suspicious
unknown
```

Le changement de version d'une règle ne doit pas effacer l'historique précédent.

---

## 10. IoC

Un IoC représente un observable effectivement qualifié comme exploitable selon les règles du projet.

Champs logiques recommandés :

```text
ioc_id
observable_id
classification
confidence
created_at
active
```

L'IoC doit rester lié à la qualification qui l'a généré.

---

## 11. Transactions

Les opérations liées à un même événement doivent être atomiques lorsque nécessaire.

Exemple :

```text
création Event
+ relation Session
+ relations Observable
```

En cas d'erreur critique, éviter un état partiellement incohérent.

---

## 12. Idempotence

Après redémarrage du pipeline :

```text
même événement
→ même event_uid
→ pas de doublon fonctionnel
```

Les insertions doivent utiliser une stratégie adaptée :

```text
UPSERT
ON CONFLICT
ou équivalent
```

Le choix exact appartient au responsable BDD.

---

## 13. Disponibilité de PostgreSQL

Si PostgreSQL est temporairement indisponible :

- le pipeline ne doit pas perdre silencieusement l'événement ;
- l'erreur doit être journalisée ;
- une stratégie de retry doit être possible ;
- la reprise ne doit pas créer de doublon.

---

## 14. Migrations

Toute modification du schéma doit être versionnée dans :

```text
database/migrations/
```

Interdiction de modifier manuellement la base de production sans migration correspondante.

---

## 15. Critères d'acceptation

- insertion d'une session ;
- insertion d'un événement ;
- observable partagé par plusieurs événements sans duplication ;
- historique d'enrichissement conservé ;
- qualification liée à sa règle ;
- double insertion d'un même `event_uid` sans doublon ;
- redémarrage du pipeline sans incohérence ;
- requêtes de lecture possibles pour Grafana.
