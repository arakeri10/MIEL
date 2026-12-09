# Runbook — repli de la stack MIEL sur un VPS (ENF-23 / CdC ENF-06 « portabilité vers un hébergement de repli »)

> **But** : ré-héberger la stack complète (Cowrie, pipeline, PostgreSQL, Grafana) sur un VPS
> amd64 si le Raspberry Pi tombe (jour de démo, carte SD, réseau, alimentation).
> **Rédigé le** : 09/12/2026 — **procédure écrite, NON testée de bout en bout** (test optionnel
> avant le 10/12 — risque R14 #207 ; sinon plan B démo local avec fixtures, doc #314).
> **Budget** : « quelques euros par mois au maximum » (CdC §5 budgétaires).
> **Taille cible** : VPS Ubuntu 24.04 LTS **amd64**, 2 vCPU / 4 Go RAM / 20 Go disque
> (la Pi 5 8 Go tourne avec ~2 Go occupés ; les images de base sont multi-arch — ENF-23 vérifié
> via `docker manifest inspect` : cowrie amd64+arm64, postgres:17 7 archs, grafana amd64+arm64).

## 1. Sauvegarde côté Pi (source)

```bash
cd /home/miel/MIEL
sudo -u miel ./deploy/miel.sh backup          # pg_dump -> backups/ (rotation MIEL_BACKUP_KEEP=7 — relever l'ancienne avant)
ls -lt backups/ | head                        # conserver le dump le plus récent (nomenclature miel-db-*.dump)
```

Récupérations optionnelles (historique et preuves) :

```bash
# quarantaine des payloads (fichiers nommés par sha256)
sudo tar czf /tmp/miel-quarantaine.tgz -C /var/lib/docker/volumes/miel_cowrie-downloads/_data .
# journal brut cowrie (le pipeline reprend à l'offset de la DB — utile pour l'historique seul)
sudo tar czf /tmp/miel-cowrie-logs.tgz -C /var/lib/docker/volumes/miel_cowrie-logs/_data .
```

Transfert vers le VPS (secret — ne jamais passer par un dépôt ou un cloud non chiffré) :

```bash
scp backups/miel-db-*.dump user@VPS:~/miel-restore/
sudo scp /home/miel/MIEL/.env user@VPS:~/miel-restore/    # .env = secrets (chmod 600 en transit)
scp /tmp/miel-quarantaine.tgz user@VPS:~/miel-restore/    # optionnel
```

## 2. Préparation du VPS

```bash
# Ubuntu 24.04 amd64 — Docker + compose v2 + git
sudo apt-get update && sudo apt-get install -y git
curl -fsSL https://get.docker.com | sh          # ou: apt install docker.io docker-compose-v2
sudo usermod -aG docker <user-admin>            # puis reconnexion
```

## 3. Déploiement

```bash
git clone https://github.com/arakeri10/MIEL_PPE.git   # dépôt privé -> PAT ou clé de déploiement
cd MIEL
cp ~/miel-restore/.env .env && chmod 600 .env
```

⚠ **Piège projet (ENF-22)** : ajouter `COMPOSE_PROJECT_NAME=miel` dans le `.env` du VPS
(avant le premier `up`) — sinon le projet compose prend le nom du dossier et les volumes
restaurés/créés ne correspondent pas. Vérifier : `docker ps` → conteneurs `miel-*`.

```bash
# Option A (recommandée) — script d'installation (installe aussi l'unité systemd de redémarrage auto) :
sudo -E MIEL_COMPOSE_PROJECT=miel ./deploy/install-pi.sh
# Option B — manuel :
MIEL_COMPOSE_PROJECT=miel docker compose up -d --build --wait
```

`--build` est **obligatoire** : l'image du pipeline est buildée localement (arm64 → amd64) ;
les images de base (cowrie/postgres/grafana) sont multi-arch et se téléchargent directement.
Durée : ~1 h (build complet) ; `install-pi.sh` seul = 41 s sur machine avec images en cache.

## 4. Restauration de la base

```bash
sudo -u miel ./deploy/miel.sh restore backups/miel-db-*.dump   # commande restore testée (banc isolé 09/12)
# vérification :
sudo docker exec -i <projet>-postgres-1 sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "select count(*) from sessions; select count(*) from events;"'
# comparer aux comptages de la Pi AVANT coupure (les dump pg_dump sont portables d'arch en arch)
```

## 5. Quarantaine et journaux (optionnel — historique)

```bash
# après l'étape 3 (volumes créés), avant tout démarrage de cowrie :
sudo tar xzf ~/miel-restore/miel-quarantaine.tgz -C /var/lib/docker/volumes/miel_cowrie-downloads/_data/
sudo chown -R 999:65534 /var/lib/docker/volumes/miel_cowrie-downloads/_data/   # cowrie = uid 999 (dnsmasq)
sudo chmod 700 /var/lib/docker/volumes/miel_cowrie-downloads/_data/ && sudo chmod 600 /var/lib/docker/volumes/miel_cowrie-downloads/_data/* 
```

Le pipeline ne re-joue pas les événements : les `ingestion_checkpoints` sont dans la base
restaurée (étape 4) → reprise à l'offset exact, sans doublon (EF-06).

## 6. Exposition et pare-feu

- **Redirection de ports** : reproduire celle de la Pi — relever le mapping réel sur la Pi
  (`sudo docker ps --filter name=miel` → colonnes PORTS) et répliquer sur le VPS
  (la Pi expose Cowrie en SSH 22 / Telnet 23 via `COWRIE_BIND_ADDR=0.0.0.0` + redirection
  UniFi ; le compose par défaut publie 2222/2223 sur 127.0.0.1).
- **Pare-feu sortant (ENF-05)** : appliquer les règles nftables de la Pi (cowrie sans Internet
  direct ; pipeline → APIs AbuseIPDB/VirusTotal uniquement ; postgres/Grafana sans sortie) —
  procédure et scripts du dépôt (`. ` — voir ENF-05, livrés le 09/12/2026).
- **SSH d'administration** sur port dédié (ENF-04 : 8822 sur la Pi — même choix sur le VPS) ;
  dashboard Grafana réservé au VLAN/VPN de l'équipe (CdC §5).

## 7. Vérification (recette express)

```bash
sudo -u miel ./deploy/miel.sh status      # 4/4 healthy
sudo -u miel ./deploy/miel.sh diag
# session de test : telnet <IP-VPS> 23 -> bannière Cowrie ; puis `wget https://secure.eicar.org/eicar.com`
#   -> fichier en quarantaine (EF-03 rejouable sur le VPS)
sudo docker logs <projet>-pipeline --tail 20    # ingestion normale, enrichissements en cours
curl -s http://127.0.0.1:3000/api/health        # database: ok
```

Puis : une attaque réelle capturée dans Grafana (le dashboard se remplit) = repli opérationnel.

## 8. Repli inverse (retour sur la Pi)

Même procédure en sens inverse : `miel.sh backup` sur le VPS → transfert → `miel.sh restore`
sur la Pi. Le dump PostgreSQL est portable (arch indépendants) ; la quarantaine et les journaux
aussi. Prévoir la fenêtre de continuité ENF-17 : tout redéploiement remet le compteur à zéro.

## Limites connues

1. **Procédure non testée de bout en bout** (écrite le 09/12/2026) — un test réel sur VPS
   location courte clôturerait R14 avant le 10/12 (décision équipe).
2. Les quotas API gratuits sont ceux du `.env` (VirusTotal 4 req/min, 500/j ; AbuseIPDB 1000/j) —
   portables tels quels, mais un VPS partagé n'a pas d'impact sur les quotas ; le cache
   (`enrichments`) évite les doublons après restauration.
3. Les images de base sont épinglées par tags (postgres:17, grafana, cowrie) — un futur major
   mineur could introduire des écarts ; le `compose up --build` du pipeline reste reproductible.
4. `install-pi.sh` installe une unité systemd (`miel.service`) — sur le VPS, assumer
   `systemctl enable miel` (redémarrage auto au boot) ou désactiver si non désiré.