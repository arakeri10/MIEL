# MIEL_PPE

Plateforme de honeypot : **Cowrie** attire et enregistre les attaques SSH/Telnet, le **pipeline** Python extrait et enrichit les observables (IP, URL, SHA-256), **PostgreSQL** les stocke et **Grafana** les affiche. Un **rapport journalier** en Markdown résume chaque jour la veille.

```text
 Internet ──► Cowrie ──(logs JSON)──► Pipeline ──► PostgreSQL ──(vues grafana_*)──► Grafana
             (dmz)                    (backend)    (backend)                       (localhost:3000)
                                                 └──► rapport journalier (hôte, timer 06:00) ──► reports/
```

Cible de déploiement : Raspberry Pi 5. Les quatre services tournent dans Docker, orchestrés par [docker-compose.yml](docker-compose.yml) ; le rapport journalier tourne sur l'hôte, lancé par un timer systemd.

## État de l'intégration

| Liaison | État |
|---|---|
| Cowrie → Pipeline | intégrée et testée (volume partagé `cowrie-logs`, tests d'intégration) |
| Pipeline → PostgreSQL | intégrée et testée (adaptateur `app/database/writer.py`, écriture par lots sans perte ni doublon, tests d'intégration) |
| PostgreSQL → Grafana | intégrée et testée (datasource et dashboard provisionnés, compte lecture seule) |
| PostgreSQL → rapport journalier | intégré et testé (`app/reporting/`, compte `miel_app`) ; lancé chaque jour à 06:00 par le timer systemd `miel-rapport` |
| Déploiement sur le Raspberry Pi | déployé et validé avec [deploy/install-pi.sh](deploy/install-pi.sh) (stack et service systemd ; relancer le script pour installer le timer du rapport) |

## Démarrage rapide

Prérequis : Docker Desktop lancé (Windows) ou Docker Engine + Compose (Linux / Pi).

```bash
cp .env.example .env          # PowerShell : Copy-Item .env.example .env ; puis remplacer chaque CHANGE_ME
deploy/miel.sh up             # ou : docker compose up -d --build --wait
deploy/miel.sh status         # les 4 services doivent être "healthy"
```

Ouvrir http://localhost:3000 (utilisateur `admin`, mot de passe `GF_SECURITY_ADMIN_PASSWORD`), puis **Dashboards → MIEL → MIEL — Vue d'ensemble**. Les panels se remplissent dès que Cowrie enregistre des attaques.

Cowrie écoute sur `127.0.0.1:2222` (SSH) et `127.0.0.1:2223` (Telnet) par défaut. Exploitation (sauvegarde, mise à jour, diagnostic, Raspberry Pi) : [deploy/README.md](deploy/README.md). Démo BDD + Grafana seule : [docs/runbooks/demo-bdd-grafana.md](docs/runbooks/demo-bdd-grafana.md).

Rapport journalier à la demande (sur l'hôte, venv `.venv` avec `requirements.txt`) : `scripts/rapport_journalier.sh --date AAAA-MM-JJ`, écrit dans `reports/`.

## Arborescence

```text
app/        code du pipeline (python -m app) : parsing, enrichment, qualification, database, reporting
tests/      tests pytest du pipeline (fixtures/ = logs d'exemple) ; integration/ = tests et mesures de la stack Docker
demo/       démo complète du pipeline sur demo/sample_data/
data/       fichiers temporaires et offsets (ignoré par Git)
postgres/   init-roles.sh (comptes miel_app / miel_grafana) et migrations/ (schéma, 001 à 005)
database/   miel_db.py : migrations, état, démo, export/import CSV, tests SQL
scripts/    rapport_journalier.sh (rapport du jour) et purge_retention.py (purge RGPD)
grafana/    provisioning et tableaux de bord
deploy/     exploitation : miel.sh (up, backup, restore, update, diag), installation Pi, service et timer systemd
docs/       cahier des charges, RGPD, API d'enrichissement, doc du pipeline, fiches de mission (guides/) et runbooks
```

## Documentation par partie

| Partie | Documentation |
|---|---|
| Honeypot & réseau | [docs/guides/README_01_Honeypot_Reseau.md](docs/guides/README_01_Honeypot_Reseau.md) |
| Pipeline d'extraction | [docs/README_02_Pipeline_Extraction.md](docs/README_02_Pipeline_Extraction.md) |
| CTI & enrichissement | [docs/guides/README_03_CTI_Enrichissement.md](docs/guides/README_03_CTI_Enrichissement.md) |
| Base de données | [docs/guides/README_04_Base_de_Donnees.md](docs/guides/README_04_Base_de_Donnees.md) |
| Grafana (requêtes des panels) | [grafana/QUERIES.md](grafana/QUERIES.md) |
| DevOps & intégration | [docs/guides/README_06_DevOps_Integration.md](docs/guides/README_06_DevOps_Integration.md), [deploy/README.md](deploy/README.md) |
| Rapport journalier | [deploy/README.md](deploy/README.md) (timer), [app/reporting/](app/reporting/) |
| RGPD (conservation, purge) | [docs/rgpd.md](docs/rgpd.md) |
| Procédures (runbooks) | [docs/runbooks/](docs/runbooks/) |

## Règles à connaître

- **Secrets** : uniquement dans `.env`, qui n'est jamais commité. [.env.example](.env.example) sert de modèle.
- **Base de données** : le schéma évolue uniquement par nouvelles migrations (`postgres/migrations/006_...sql` pour la prochaine). On ne modifie jamais une migration déjà appliquée.
- **Grafana** lit uniquement les vues `grafana_*`, avec le compte en lecture seule `miel_grafana`.
- **Cowrie** reste limité à `127.0.0.1` (valeur par défaut de `COWRIE_BIND_ADDR`) tant qu'on n'est pas sur le Raspberry Pi et son réseau isolé. Ne jamais l'exposer depuis un poste personnel.
- **Fins de ligne** : [.gitattributes](.gitattributes) force LF sur les scripts et fichiers lus par Linux. Ne pas le supprimer (sinon l'init PostgreSQL échoue sous Windows).
