# MIEL_PPE

Plateforme de honeypot : **Cowrie** attire et enregistre les attaques SSH/Telnet, le **pipeline** Python extrait et enrichit les observables (IP, URL, SHA-256), **PostgreSQL** les stocke et **Grafana** les affiche.

```text
 Internet ──► Cowrie ──(logs JSON)──► Pipeline ──► PostgreSQL ──(vues grafana_*)──► Grafana
             (dmz)                    (backend)    (backend)                       (localhost:3000)
```

Cible de déploiement : Raspberry Pi 5. Tout tourne dans Docker, orchestré par [docker-compose.yml](docker-compose.yml).

## État de l'intégration

| Liaison | État |
|---|---|
| PostgreSQL → Grafana | intégrée et testée (données de démo, poste de dev Windows) |
| Pipeline → PostgreSQL | extraction et payload JSON disponibles ; adaptateur PostgreSQL à brancher |
| Cowrie → Pipeline | ⏳ à tester une fois la liaison précédente faite |
| Déploiement sur le Raspberry Pi | ⏳ à faire |

## Démarrage rapide (BDD + Grafana)

Prérequis : Docker Desktop lancé.

```powershell
Copy-Item .env.example .env        # puis remplacer chaque CHANGE_ME
docker compose up -d postgres grafana
```

Ouvrir http://localhost:3000 (utilisateur `admin`, mot de passe `GF_SECURITY_ADMIN_PASSWORD`), puis **Dashboards → MIEL → MIEL — Vue d'ensemble**. Les panels restent vides tant que rien n'écrit dans la base.

Procédure complète, résultats attendus et dépannage : [docs/runbooks/demo-bdd-grafana.md](docs/runbooks/demo-bdd-grafana.md).

## Arborescence

```text
app/        code du pipeline (python -m app) : parsing, enrichment, qualification, database, reporting
tests/      tests pytest du pipeline (fixtures/ = logs d'exemple)
demo/       démo complète du pipeline sur demo/sample_data/
data/       fichiers temporaires et offsets (ignoré par Git)
postgres/   init-roles.sh (comptes miel_app / miel_grafana) et migrations/ (schéma)
grafana/    provisioning et tableaux de bord
docs/       doc du pipeline, fiches de mission (guides/) et runbooks
```

## Documentation par partie

| Partie | Documentation |
|---|---|
| Honeypot & réseau | [docs/guides/README_01_Honeypot_Reseau.md](docs/guides/README_01_Honeypot_Reseau.md) |
| Pipeline d'extraction | [docs/README_02_Pipeline_Extraction.md](docs/README_02_Pipeline_Extraction.md) |
| CTI & enrichissement | [docs/guides/README_03_CTI_Enrichissement.md](docs/guides/README_03_CTI_Enrichissement.md) |
| Base de données | [docs/guides/README_04_Base_de_Donnees.md](docs/guides/README_04_Base_de_Donnees.md) |
| Grafana (requêtes des panels) | [grafana/QUERIES.md](grafana/QUERIES.md) |
| DevOps & intégration | [docs/guides/README_06_DevOps_Integration.md](docs/guides/README_06_DevOps_Integration.md) |
| Procédures (runbooks) | [docs/runbooks/](docs/runbooks/) |

## Règles à connaître

- **Secrets** : uniquement dans `.env`, qui n'est jamais commité. [.env.example](.env.example) sert de modèle.
- **Base de données** : le schéma évolue uniquement par nouvelles migrations (`postgres/migrations/002_...sql`). On ne modifie jamais une migration déjà appliquée.
- **Grafana** lit uniquement les vues `grafana_*`, avec le compte en lecture seule `miel_grafana`.
- **Cowrie** reste limité à `127.0.0.1` tant qu'on n'est pas sur le Raspberry Pi et son réseau isolé. Ne jamais l'exposer depuis un poste personnel.
