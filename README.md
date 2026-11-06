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
| PostgreSQL → Grafana | ✅ intégrée et testée (données de démo, poste de dev Windows) |
| Pipeline → PostgreSQL | ⏳ à faire : le module `pipeline/src/miel/storage/` et le point d'entrée `__main__.py` n'existent pas encore |
| Cowrie → Pipeline | ⏳ à tester une fois la liaison précédente faite |
| Déploiement sur le Raspberry Pi | ⏳ à faire |

## Démarrage rapide (BDD + Grafana)

Prérequis : Docker Desktop lancé, Python 3.8+.

```powershell
Copy-Item .env.example .env        # puis remplacer chaque CHANGE_ME
docker compose up -d postgres grafana
python database/miel_db.py demo    # 3 attaques fictives
```

Ouvrir http://localhost:3000 (utilisateur `admin`, mot de passe `GF_SECURITY_ADMIN_PASSWORD`), puis **Dashboards → MIEL → MIEL — Vue d'ensemble**.

Procédure complète, résultats attendus et dépannage : [docs/runbooks/demo-bdd-grafana.md](docs/runbooks/demo-bdd-grafana.md).

## Documentation par partie

| Partie | Documentation |
|---|---|
| Honeypot & réseau | [cowrie/README_01_Honeypot_Reseau.md](cowrie/README_01_Honeypot_Reseau.md) |
| Pipeline d'extraction | [pipeline/README_02_Pipeline_Extraction.md](pipeline/README_02_Pipeline_Extraction.md) |
| CTI & enrichissement | [docs/README_03_CTI_Enrichissement.md](docs/README_03_CTI_Enrichissement.md) |
| Base de données | [database/README_04_Base_de_Donnees.md](database/README_04_Base_de_Donnees.md) |
| Grafana (requêtes des panels) | [grafana/QUERIES.md](grafana/QUERIES.md) |
| DevOps & intégration | [deploy/README_06_DevOps_Integration.md](deploy/README_06_DevOps_Integration.md) |
| Contrats entre composants | [docs/contracts/](docs/contracts/) |
| Procédures (runbooks) | [docs/runbooks/](docs/runbooks/) |

## Règles à connaître

- **Secrets** : uniquement dans `.env`, qui n'est jamais commité. [.env.example](.env.example) sert de modèle.
- **Base de données** : le schéma évolue uniquement par nouvelles migrations (`database/migrations/002_...sql`). On ne modifie jamais une migration déjà appliquée.
- **Grafana** lit uniquement les vues `grafana_*`, avec le compte en lecture seule `miel_grafana`.
- **Cowrie** reste limité à `127.0.0.1` tant qu'on n'est pas sur le Raspberry Pi et son réseau isolé. Ne jamais l'exposer depuis un poste personnel.
