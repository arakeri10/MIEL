# deploy/ — exploitation de la stack MIEL

| Fichier | Rôle |
|---|---|
| [miel.sh](miel.sh) | point d'entrée unique : démarrer, arrêter, état, logs, sauvegarde, restauration, migration, mise à jour, diagnostic |
| [install-pi.sh](install-pi.sh) | installation sur Raspberry Pi 5 : Docker, vérification du `.env`, service systemd, démarrage |
| [systemd/miel.service](systemd/miel.service) | démarrage de la stack au boot du Pi (installé par `install-pi.sh`) |
| [systemd/miel-rapport.service](systemd/miel-rapport.service) + [.timer](systemd/miel-rapport.timer) | rapport journalier de la veille, chaque jour à 06:00, dans `reports/` (installés par `install-pi.sh`) |

Toutes les commandes se lancent depuis la racine du dépôt. Sous Windows, utiliser **Git Bash** (`bash deploy/miel.sh ...`).

## Commandes

```bash
deploy/miel.sh up              # construit, démarre, attend que les 4 services soient sains
deploy/miel.sh status          # état + santé
deploy/miel.sh logs pipeline   # suit les logs d'un service
deploy/miel.sh backup          # base (pg_dump) + logs bruts Cowrie dans backups/
deploy/miel.sh restore backups/miel-db-AAAAMMJJ-HHMMSS.dump
deploy/miel.sh migrate         # applique les nouvelles migrations postgres/migrations/
deploy/miel.sh update          # backup, git pull, rebuild, redémarrage, migrations
deploy/miel.sh diag > diag.txt # rapport de diagnostic, sans aucune valeur de secret
deploy/miel.sh down            # arrêt, données conservées
```

`up` et `update` refusent de démarrer si `.env` est absent ou contient encore un `CHANGE_ME`.

## Raspberry Pi

```bash
git clone <dépôt> ~/miel && cd ~/miel
cp .env.example .env && nano .env     # remplacer chaque CHANGE_ME
sudo deploy/install-pi.sh
```

Exposition de Cowrie : par défaut `127.0.0.1:2222/2223`. Sur le Pi seulement, et si le responsable réseau l'a validé : `COWRIE_BIND_ADDR=0.0.0.0`, `COWRIE_SSH_PORT=22`, `COWRIE_TELNET_PORT=23` dans `.env`. Le vrai `sshd` du Pi doit alors être déplacé sur un autre port **avant** (le script s'arrête si le port 22 est occupé).

Rapport journalier : `install-pi.sh` crée le venv `.venv` et active `miel-rapport.timer`.

```bash
systemctl list-timers miel-rapport.timer    # prochain déclenchement
sudo systemctl start miel-rapport           # rapport de la veille, tout de suite
scripts/rapport_journalier.sh --date 2026-12-09   # rapport d'un jour donné
journalctl -u miel-rapport                  # journal (aussi dans logs/rapport_journalier.log)
```

> État : stack et `miel.service` déployés et validés sur le Raspberry Pi avec `install-pi.sh`. Le timer `miel-rapport` (ajouté le 10/12/2026) s'installe en relançant `sudo deploy/install-pi.sh`. Les images utilisées existent en arm64 (Cowrie figé par digest multi-arch, `postgres:17`, `grafana/grafana:13.3.0`, `python:3.12-slim`).

## Healthchecks

| Service | Vérification | Pourquoi |
|---|---|---|
| cowrie | port 2222 en écoute dans `/proc/net/tcp` | pas de connexion au port : Cowrie l'enregistrerait comme une attaque |
| pipeline | fichier `/app/state/.heartbeat` modifié il y a moins de 60 s | prouve que la boucle de lecture tourne, pas seulement que le processus existe |
| postgres | `pg_isready` | |
| grafana | `GET /api/health` | |

## Tests d'intégration et mesures

```bash
pip install -r requirements.txt
MIEL_INTEGRATION=1 python -m pytest tests/integration -v      # PowerShell : $env:MIEL_INTEGRATION="1"
python tests/integration/measure.py                           # indicateurs, 5 répétitions
python tests/integration/measure.py --runs 1 --only startup_warm,e2e   # version courte (démo)
```

Ils utilisent un projet Compose séparé (`miel-it`) et ne touchent jamais à la stack `miel` ni à ses volumes. Les mesures écrivent des données brutes horodatées dans `tests/integration/results/<date>/` (`raw_measurements.csv`, `environment.json`, `summary.md`). Les objectifs sont définis en tête de [measure.py](../tests/integration/measure.py).

Le flux Cowrie → pipeline est testé **sans réseau** par défaut : de faux événements (IP de documentation `198.51.100.77`) sont ajoutés à `cowrie.json` par un conteneur sans réseau. La variante avec une vraie connexion SSH vers le Cowrie local (`127.0.0.1`, bannière seulement, aucun login) ne s'exécute qu'à la demande : `MIEL_IT_SSH=1` pour les tests, `--ssh` pour les mesures.
