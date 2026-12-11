# Requêtes des panels Grafana : MIEL — Vue d'ensemble

Dashboard : `grafana/dashboards/miel-vue-ensemble.json`. Datasource : `MIEL PostgreSQL` (uid `miel-postgres`), utilisateur `miel_grafana` (lecture seule, **vues `grafana_*` uniquement**).

Les vues viennent de la migration `postgres/migrations/001_initial_schema.sql` (section 12). Elles sont l'interface entre la base et Grafana : on n'interroge jamais les tables directement, et on ne modifie pas la base pour un besoin Grafana (si une donnée manque, on demande une nouvelle vue dans une migration suivante).

Macros Grafana utilisées :
- `$__timeFilter(col)` : remplacée par `col BETWEEN <début> AND <fin>` de la plage de temps choisie en haut à droite.
- `$__timeGroupAlias(col, $__interval)` : découpe le temps en tranches adaptées au zoom et nomme la colonne `time`.

Rafraîchissement : le dashboard a `"refresh": "10s"` (EF-25 : affichage ≤ 30 s, refresh ≤ 10 s). Le provisioning relit le fichier toutes les 10 s (`updateIntervalSeconds`) : une modification du JSON est prise en compte sans redémarrer Grafana.

Coûts mesurés le 09/12/2026 sur le Raspberry Pi (876 événements, 166 sessions, 302 artefacts) : chaque requête de panel s'exécute en < 1,5 ms côté PostgreSQL (`EXPLAIN ANALYZE`, rôle `miel_grafana`) et en 11-15 ms de bout en bout via l'API Grafana (`/api/ds/query`, médiane sur 10 appels). Les anciennes mesures du labo (≈ 15-20 ms pour 100 000 événements, schéma factice) restent l'ordre de grandeur attendu en volumétrie.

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

## 4. Dernières commandes tapées

| | |
|---|---|
| Exigence | EF-24 (commandes), EF-25 (voir un événement arriver en direct) |
| But | Les 20 dernières commandes saisies dans le faux shell, avec l'IP source |
| Vue | `grafana_commands` |
| Visualisation | Table |

```sql
SELECT
  time AS "heure",
  src_ip AS "IP source",
  command AS "commande"
FROM grafana_commands
WHERE $__timeFilter(time)
ORDER BY time DESC
LIMIT 20
```

Notes : `command` est déjà tronquée pour l'affichage par la vue (`truncate_for_display`). C'est ce panel qui sert au chrono de démo (une commande tapée dans Cowrie doit apparaître ici en ≤ 30 s).

---

## 5. Pays d'origine des attaques (carte)

| | |
|---|---|
| Exigence | EF-24 (carte), EF-19 (géolocalisation affichée) |
| But | Nombre de sessions et d'IP par pays sur la période |
| Vues | `grafana_attack_events`, `grafana_source_ips` (`country_code`, ISO 3166-1 alpha-2, issu d'AbuseIPDB) |
| Visualisation | Geomap, couche *Markers*, emplacement *Coords* (`lat`, `lon`), taille et couleur = `sessions` |

```sql
WITH s AS (
  SELECT src_ip, count(*) AS sessions
  FROM grafana_attack_events
  WHERE $__timeFilter(time)
    AND event_type = 'session_connect'
  GROUP BY src_ip
),
c AS (
  SELECT r.country_code, count(*) AS ips, sum(s.sessions) AS sessions
  FROM s JOIN grafana_source_ips r ON r.src_ip = s.src_ip
  WHERE r.country_code IS NOT NULL
  GROUP BY r.country_code
)
SELECT c.country_code AS "pays", g.lat, g.lon, c.ips AS "IP", c.sessions AS "sessions"
FROM c
JOIN (VALUES ('AD',42.55,1.6), /* … 251 pays … */ ('ZW',-19.02,29.15)) AS g(cc, lat, lon)
  ON g.cc = c.country_code
ORDER BY c.sessions DESC
```

Notes :
- La table de correspondance ISO2 → lat/lon est **statique, dans le JSON du dashboard** (clause `VALUES`, 251 pays). Elle est générée à partir des centroïdes du gazetteer livré avec Grafana 13.3.0 (`public/gazetteer/countries.json`), arrondis à 0,01°. Aucune table ni vue supplémentaire en base.
- Les IP pas encore enrichies (`country_code` NULL) n'apparaissent pas sur la carte ; elles restent comptées dans les panels 1 et 2.
- Le fond de carte (tuiles CARTO) est chargé par le navigateur : il faut un accès Internet côté poste de démo. Sans Internet, les points s'affichent quand même, mais sans fond.

---

## 6. IoC qualifiés

| | |
|---|---|
| Exigence | EF-24 (IoCs) |
| But | Les 50 derniers observables qualifiés `malicious` ou `suspicious`, avec la règle appliquée |
| Vue | `grafana_iocs` (une ligne par observable : la qualification la plus récente + `occurrences`, migration 005) |
| Visualisation | Table, colonne `classification` colorée (malicious = rouge, suspicious = orange) |

```sql
SELECT
  qualified_at AS "qualifié le",
  observable_type AS "type",
  observable_value AS "valeur",
  classification,
  rule_id AS "règle",
  occurrences AS "observations",
  last_seen AS "dernière observation"
FROM grafana_iocs
WHERE $__timeFilter(last_seen)
ORDER BY qualified_at DESC
LIMIT 50
```

Note : la vue n'expose pas la colonne `reason` de `qualifications` ; il faudrait l'ajouter à `grafana_iocs` dans une migration si on veut l'afficher.

## Vues et droits requis

| Vue | Utilisée par |
|---|---|
| `grafana_attack_events` | panels 1, 2, 5 |
| `grafana_source_ips` | panels 2, 5 |
| `grafana_login_attempts` | panel 3 |
| `grafana_commands` | panel 4 |
| `grafana_iocs` | panel 6 |

`miel_grafana` : `SELECT` sur les vues `grafana_*` uniquement (accordé par la migration 001).
