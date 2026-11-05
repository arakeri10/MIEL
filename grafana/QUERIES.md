# Requêtes des panels Grafana : MIEL — Vue d'ensemble

Dashboard : `grafana/dashboards/miel-vue-ensemble.json`. Datasource : `MIEL PostgreSQL` (uid `miel-postgres`), utilisateur `grafana_ro` (lecture seule, **vues uniquement**).

> Brouillon basé sur le schéma **factice** du labo. Quand le schéma définitif arrivera (responsable BDD), mettre à jour les noms de vues et de colonnes puis ré-exporter le JSON.

Macros Grafana utilisées :
- `$__timeFilter(col)` : remplacée par `col BETWEEN <début> AND <fin>` de la plage de temps choisie en haut à droite.
- `$__timeGroupAlias(col, $__interval)` : découpe le temps en tranches adaptées au zoom et nomme la colonne `time`.

Les durées d'exécution ci-dessous ont été mesurées sur **100 000 événements factices** sur 7 jours (`EXPLAIN ANALYZE`, PostgreSQL 16, poste de développement). À remesurer sur le Raspberry Pi 5 avec les vraies données (test « volumétrie » du plan).

---

## 1. Volume d'attaques (sessions)

| | |
|---|---|
| Exigence | EF-24 (volume d'attaques dans le temps) |
| But | Nombre de sessions d'attaquants par tranche de temps |
| Vue | `v_events` |
| Visualisation | Time series |
| Coût estimé | ≈ 20 ms pour 100 000 événements |
| Index utile | `events (event_ts)` |

```sql
SELECT
  $__timeGroupAlias(event_ts, $__interval),
  count(*) AS "sessions"
FROM v_events
WHERE $__timeFilter(event_ts)
  AND event_type = 'connect'
GROUP BY 1
ORDER BY 1
```

Pourquoi `connect` : une ligne `connect` = une session qui arrive. Compter les `login` compterait chaque essai de mot de passe (1 à 6 par session).

---

## 2. Top 10 IP attaquantes (score AbuseIPDB)

| | |
|---|---|
| Exigence | EF-24 (top IP) |
| But | Les 10 IP les plus actives sur la période, avec leur score AbuseIPDB entre parenthèses (`?` si pas encore enrichie) |
| Vues | `v_events`, `v_ip_reputation` |
| Visualisation | Bar gauge (Show : *All values*, orientation horizontale, Min = 0) |
| Coût estimé | ≈ 20 ms pour 100 000 événements |
| Index utile | `events (event_ts)`, `events (src_ip, event_ts)` |

```sql
SELECT
  host(e.src_ip) || ' (' || coalesce(max(r.score)::text, '?') || ')' AS ip,
  count(*) AS sessions
FROM v_events e
LEFT JOIN v_ip_reputation r ON r.ip = host(e.src_ip)
WHERE $__timeFilter(e.event_ts)
  AND e.event_type = 'connect'
GROUP BY e.src_ip
ORDER BY count(*) DESC
LIMIT 10
```

Notes : `LEFT JOIN` pour garder les IP sans enrichissement (un `JOIN` simple les ferait disparaître du top). `max(r.score)` car il n'y a qu'un score par IP, mais `GROUP BY` impose un agrégat.

---

## 3. Identifiants les plus tentés

| | |
|---|---|
| Exigence | EF-24 (identifiants les plus tentés), EF-26 (aucun mot de passe en clair) |
| But | Les 10 noms d'utilisateur les plus essayés sur la période |
| Vue | `v_events` |
| Visualisation | Bar gauge (Show : *All values*, Min = 0) |
| Coût estimé | ≈ 15 ms pour 100 000 événements |
| Index utile | `events (event_ts)` |

```sql
SELECT
  username AS "login",
  count(*) AS "tentatives"
FROM v_events
WHERE $__timeFilter(event_ts)
  AND event_type = 'login'
  AND username IS NOT NULL
GROUP BY username
ORDER BY count(*) DESC
LIMIT 10
```

Notes : on compte chaque essai (`login`). Aucun mot de passe n'est affiché ; la vue `v_events` n'expose que `password_masked`.

---

## Vues et droits requis

| Vue | Fichier source (labo) | Utilisée par |
|---|---|---|
| `v_events` | `01_schema_factice.sql` | panels 1, 2, 3 |
| `v_ip_reputation` | `02_vue_ip_reputation.sql` | panel 2 |
| `v_iocs` | `01_schema_factice.sql` | (à venir : derniers IoCs) |

`grafana_ro` : `SELECT` sur ces vues uniquement.

## À faire / questions ouvertes
- Panels restants du dashboard : commandes, répartition des scores, derniers IoCs, état de la file, fraîcheur des données, payloads.
- Confirmer avec le responsable BDD les noms définitifs, les index et la forme du masquage des mots de passe.
