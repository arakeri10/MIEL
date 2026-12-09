# Requêtes des panels Grafana : MIEL — Vue d'ensemble

Dashboard : `grafana/dashboards/miel-vue-ensemble.json`. Datasource : `MIEL PostgreSQL` (uid `miel-postgres`), utilisateur `miel_grafana` (lecture seule, **vues `grafana_*` uniquement**).

Les vues viennent de la migration `postgres/migrations/001_initial_schema.sql` (section 12). Elles sont l'interface entre la base et Grafana : on n'interroge jamais les tables directement, et on ne modifie pas la base pour un besoin Grafana (si une donnée manque, on demande une nouvelle vue dans une migration suivante).

Macros Grafana utilisées :
- `$__timeFilter(col)` : remplacée par `col BETWEEN <début> AND <fin>` de la plage de temps choisie en haut à droite.
- `$__timeGroupAlias(col, $__interval)` : découpe le temps en tranches adaptées au zoom et nomme la colonne `time`.

Coûts : les mesures faites sur le schéma factice du labo (≈ 15-20 ms pour 100 000 événements) ne valent plus pour le vrai schéma. **À remesurer** avec `EXPLAIN ANALYZE` sur le Raspberry Pi 5 avec les vraies données (test « volumétrie » du plan).

---

## 1. Volume d'attaques (sessions)

| | |
|---|---|
| Exigence | EF-24 (volume d'attaques dans le temps) |
| But | Nombre de sessions d'attaquants par tranche de temps |
| Vue | `grafana_attack_events` |
| Visualisation | Time series |
| Index utile | `events (event_type, occurred_at)` |

```sql
SELECT
  $__timeGroupAlias(time, $__interval),
  count(*) AS "sessions"
FROM grafana_attack_events
WHERE $__timeFilter(time)
  AND event_type = 'session_connect'
GROUP BY 1
ORDER BY 1
```

Pourquoi `session_connect` : une ligne `session_connect` = une session qui arrive. Compter les `login_failed` compterait chaque essai de mot de passe (plusieurs par session).

---

## 2. Top 10 IP attaquantes (score AbuseIPDB)

| | |
|---|---|
| Exigence | EF-24 (top IP) |
| But | Les 10 IP les plus actives sur la période, avec leur score AbuseIPDB entre parenthèses (`?` si pas encore enrichie) |
| Vues | `grafana_attack_events`, `grafana_source_ips` |
| Visualisation | Bar gauge (Show : *All values*, orientation horizontale, Min = 0) |
| Index utile | `events (event_type, occurred_at)` |

```sql
WITH top AS (
  SELECT src_ip, count(*) AS sessions
  FROM grafana_attack_events
  WHERE $__timeFilter(time)
    AND event_type = 'session_connect'
  GROUP BY src_ip
  ORDER BY count(*) DESC
  LIMIT 10
)
SELECT
  t.src_ip || ' (' || coalesce(r.abuseipdb_score::text, '?') || ')' AS ip,
  t.sessions
FROM top t
LEFT JOIN grafana_source_ips r ON r.src_ip = t.src_ip
ORDER BY t.sessions DESC
```

Notes :
- On calcule d'abord le top 10 sur la période, puis on va chercher le score de ces 10 IP seulement.
- `LEFT JOIN` pour garder les IP sans enrichissement (un `JOIN` simple les ferait disparaître du top).
- `abuseipdb_score` vaut `NULL` (affiché `?`) tant que l'IP n'est pas enrichie (table `enrichments`, migrations 002 et 003). La requête n'a pas eu à changer.
- Dans les vues, `src_ip` est déjà du texte (`host(...)`), pas besoin de conversion.

---

## 3. Identifiants les plus tentés

| | |
|---|---|
| Exigence | EF-24 (identifiants les plus tentés), EF-26 (aucun mot de passe en clair) |
| But | Les 10 noms d'utilisateur les plus essayés sur la période |
| Vue | `grafana_login_attempts` |
| Visualisation | Bar gauge (Show : *All values*, Min = 0) |
| Index utile | `events (event_type, occurred_at)` |

```sql
SELECT
  username AS "login",
  count(*) AS "tentatives"
FROM grafana_login_attempts
WHERE $__timeFilter(time)
  AND username IS NOT NULL
GROUP BY username
ORDER BY count(*) DESC
LIMIT 10
```

Notes : une ligne de la vue = une tentative (`login_failed` ou `login_success`). Aucun mot de passe n'est affiché ; la vue n'expose que `password_masked`. Pour un top sur tout l'historique (sans filtre de période), la vue `grafana_credentials_stats` existe aussi.

---

## Vues et droits requis

| Vue | Utilisée par |
|---|---|
| `grafana_attack_events` | panels 1, 2 |
| `grafana_source_ips` | panel 2 |
| `grafana_login_attempts` | panel 3 |
| `grafana_iocs` | (derniers IoCs malicious/suspicious, migration 003) |

`miel_grafana` : `SELECT` sur les vues `grafana_*` uniquement (accordé par la migration 001).
