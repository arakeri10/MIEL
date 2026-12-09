# Runbook : démo BDD + Grafana

Objectif : montrer que PostgreSQL et Grafana fonctionnent ensemble, avec des données de démonstration, **sans** Cowrie ni pipeline.

Testé sur : Windows 11, Docker Desktop, PowerShell, Python 3.12 (novembre 2026).

Toutes les commandes se lancent depuis la **racine du dépôt** (là où se trouve `docker-compose.yml`).

---

## 1. Prérequis

- **Docker Desktop** lancé (l'icône doit indiquer « running »).
- **Python 3.8+** (aucune bibliothèque à installer : `database/miel_db.py` n'utilise que la bibliothèque standard).
- Dépôt cloné **après** l'ajout du fichier `.gitattributes`. Sinon, voir [Dépannage](#6-dépannage) : « `bash\r` ».

## 2. Préparer le `.env` (une seule fois)

```powershell
Copy-Item .env.example .env
```

Puis ouvrir `.env` et remplacer chaque `CHANGE_ME`. **C'est toi qui choisis les valeurs** : la base et les comptes sont créés avec, au premier lancement.

| Variable | Rôle | Valeur |
|---|---|---|
| `POSTGRES_DB` | nom de la base | `miel` |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` | compte **admin** Postgres (schéma, migrations, suppressions) | au choix, **sauf** `miel_app` ou `miel_grafana` (refusés par le script d'init) |
| `MIEL_APP_PASSWORD` | compte Postgres `miel_app` du pipeline (lecture/écriture, pas de suppression) | au choix (obligatoire même sans pipeline) |
| `MIEL_GRAFANA_PASSWORD` | compte Postgres `miel_grafana` que **Grafana** utilise pour lire les vues | au choix |
| `GF_SECURITY_ADMIN_PASSWORD` | mot de passe pour **se connecter à l'interface web** Grafana (utilisateur `admin`) | au choix |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | clés API d'enrichissement | vides (optionnelles, inutiles pour cette démo) |

À savoir :
- Mots de passe : lettres et chiffres uniquement. Éviter `$`, `#`, guillemets et espaces (interprétés par Docker Compose).
- Le `.env` doit être **à la racine**, à côté de `docker-compose.yml`. Ailleurs, il n'est pas lu.
- Changer un mot de passe dans `.env` **après** le premier lancement ne change rien dans Postgres : il faut réinitialiser (étape 5).

## 3. Lancer

```powershell
docker compose up -d postgres grafana
docker compose ps
```

Attendre que `postgres` soit `healthy`. Vérifier que le schéma a bien été créé :

```powershell
docker compose logs postgres | Select-String "miel-init"
```

On doit voir `application de 001_initial_schema.sql` puis `base "miel" prête`.

## 4. Démo

### 4.1 Grafana est connecté à la base

1. Ouvrir http://localhost:3000, se connecter avec `admin` / `GF_SECURITY_ADMIN_PASSWORD`.
2. **Connections → Data sources → MIEL PostgreSQL → Test** : doit afficher « Database Connection OK ».
3. **Dashboards → MIEL → MIEL — Vue d'ensemble** : les 3 panels affichent « No data » (normal, la base est vide), **sans erreur rouge**.

> Grafana se connecte avec un compte en lecture seule, `miel_grafana`, qui ne voit que les vues `grafana_*`, jamais les tables. Les mots de passe des attaquants n'y apparaissent que masqués.

### 4.2 Charger des attaques fictives

```powershell
python database/miel_db.py demo
```

Le script insère 3 sessions d'attaque (16 événements) **comme le pipeline le fera**, puis affiche ce que Grafana va lire. Il est relançable : un second passage n'ajoute aucun doublon.

### 4.3 Résultats attendus dans le dashboard

Recharger le dashboard (plage « Last 6 hours » ou plus) :

| Panel | Résultat attendu |
|---|---|
| Volume d'attaques (sessions) | 3 sessions, il y a ~3 h, ~2 h et ~1 h |
| Top 10 IP attaquantes | `203.0.113.10 (?)` → 2, `198.51.100.200 (?)` → 1 |
| Identifiants les plus tentés | `root` → 3, `admin` → 1, `ubuntu` → 1 |

Le `?` est normal : ces IP de démo n'ont pas d'enrichissement AbuseIPDB dans la table `enrichments` (le pipeline les remplit, migrations 002 et 003).

> Ces données passent par les mêmes fonctions que celles que le pipeline utilisera. Quand il sera branché, le dashboard n'aura pas à changer.

## 5. Nettoyer

**Retirer seulement la démo** (garde le reste de la base) : ouvrir psql avec le compte admin…

```powershell
docker compose exec -it postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

…puis coller :

```sql
BEGIN;
DELETE FROM sessions
 WHERE sensor = 'cowrie'
   AND session_id IN ('demo0a1b2c3d', 'demo0b1c2d3e', 'demo0c1d2e3f');
DELETE FROM observables o
 WHERE o.normalized_value IN ('203.0.113.10', '198.51.100.200', 'http://198.51.100.7/bins/x86.sh',
                              '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08')
   AND NOT EXISTS (SELECT 1 FROM event_observables eo WHERE eo.observable_id = o.observable_id);
COMMIT;
```

(`\q` pour sortir.) Les événements et artefacts suivent automatiquement (`ON DELETE CASCADE`) ; les observables, eux, doivent être supprimés à part.

**Tout réinitialiser** (efface la base et les réglages Grafana) :

```powershell
docker compose down -v
docker compose up -d postgres grafana
```

**Arrêter sans rien effacer** : `docker compose down`.

> ⚠️ Ne **jamais** charger la démo sur la base du Raspberry Pi : elle ne doit contenir que ce que Cowrie capte.

## 6. Dépannage

Problèmes déjà rencontrés pendant l'intégration, avec leur cause.

| Symptôme | Cause | Solution |
|---|---|---|
| `required variable POSTGRES_DB is missing a value` (et autres variables) | Pas de `.env` à la racine (par ex. il est resté dans `deploy/`). | Copier/créer le `.env` à côté de `docker-compose.yml`. |
| `additional properties 'grafana' not allowed` | Erreur d'indentation dans `docker-compose.yml` : un service n'est pas décalé de 2 espaces sous `services:`. | Réindenter ; vérifier avec `docker compose config --quiet`. |
| Logs Postgres : `env: 'bash\r': No such file or directory` | Le script `database/init/01_miel_init.sh` a des fins de ligne Windows (CRLF). Git les a converties au checkout sous Windows. | Le `.gitattributes` force LF. Si le fichier est déjà en CRLF : le supprimer puis `git checkout -- database/init/01_miel_init.sh`, puis réinitialiser (étape 5). |
| `relation "sessions" does not exist` | Le schéma n'a jamais été créé. Postgres ne lance l'init **que si le volume est vide** : si le premier lancement a échoué, il affiche ensuite `Skipping initialization`. | Corriger la cause du premier échec, puis `docker compose down -v` et relancer. Ou `python database/miel_db.py start`, qui rejoue l'init. |
| Grafana : test de la datasource en échec (`password authentication failed`) | Le compte `miel_grafana` n'a pas été activé (init échouée), ou le mot de passe a changé dans `.env` après la création de la base. | Réinitialiser (étape 5). |
| `miel_db.py` : service introuvable | Le script cherchait par défaut un service `db`, le compose l'appelle `postgres`. | Corrigé (défaut `postgres`). Sinon : `--service postgres`. |
| Panels en erreur « relation v_events does not exist » | Ancienne version du dashboard, écrite pour l'ancien schéma factice de labo (`grafana/lab/`, supprimé). | Utiliser la version à jour, qui lit les vues `grafana_*` (voir [grafana/QUERIES.md](../../grafana/QUERIES.md)). |

Commandes utiles :

```powershell
docker compose ps                         # état des services
docker compose logs postgres --tail 50    # init, migrations, erreurs SQL
docker compose logs grafana --tail 50     # datasource, provisioning des dashboards
docker compose config --quiet             # valide le docker-compose.yml
```

## 7. Pour aller plus loin

- Tests de la base : `python database/miel_db.py test` (voir [database/SOUTENANCE.md](../../database/SOUTENANCE.md)).
- Requêtes et choix des panels : [grafana/QUERIES.md](../../grafana/QUERIES.md).
- Contrat entre la base et Grafana : [docs/contracts/database-to-grafana.md](../contracts/database-to-grafana.md).
- Prochaine étape d'intégration : brancher le pipeline sur la base (voir l'état dans le [README](../../README.md)).
