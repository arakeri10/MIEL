#!/usr/bin/env bash
# =============================================================================
# MIEL — installation sur Raspberry Pi 5 (Raspberry Pi OS 64 bits / Debian 12)
# =============================================================================
# À lancer depuis le dépôt cloné sur le Pi :
#     sudo deploy/install-pi.sh
#
# Étapes :
#   1. vérifie l'architecture (arm64) et l'OS ;
#   2. installe Docker Engine + plugin Compose depuis le dépôt APT officiel Docker ;
#   3. ajoute l'utilisateur appelant au groupe docker ;
#   4. vérifie le .env (présent, sans CHANGE_ME) ;
#   5. installe et active le service systemd miel (démarrage au boot) ;
#      puis le venv .venv et le timer miel-rapport (rapport journalier à 06:00) ;
#   6. démarre la stack.
#
# Ne touche PAS à la configuration réseau ni au sshd du Pi : l'exposition de
# Cowrie sur les ports 22/23 est décidée par le responsable réseau (voir .env.example).
# =============================================================================

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_USER="${SUDO_USER:-$(id -un)}"

log()  { printf '[miel-install] %s\n' "$*"; }
fail() { printf '[miel-install] ERREUR : %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "à lancer avec sudo : sudo deploy/install-pi.sh"

# 1. Plateforme
arch="$(uname -m)"
[[ "$arch" == "aarch64" ]] || log "ATTENTION : architecture $arch (attendu aarch64 pour un Pi 5 64 bits)."
# shellcheck disable=SC1091
. /etc/os-release
log "système : ${PRETTY_NAME:-inconnu}"

# 2. Docker (procédure officielle : https://docs.docker.com/engine/install/debian/ ou /ubuntu/ selon ID)
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    log "Docker déjà installé : $(docker --version)"
else
    log "installation de Docker Engine et du plugin Compose..."
    apt-get update
    apt-get install -y ca-certificates curl
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/"${ID}"/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
        > /etc/apt/sources.list.d/docker.list
    apt-get update
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
fi

# 3. Groupe docker (prise en compte à la prochaine connexion)
if ! id -nG "$TARGET_USER" | grep -qw docker; then
    usermod -aG docker "$TARGET_USER"
    log "$TARGET_USER ajouté au groupe docker (se reconnecter pour l'utiliser sans sudo)."
fi

# 4. Configuration
cd "$REPO_DIR"
if [[ ! -f .env ]]; then
    cp .env.example .env
    chown "$TARGET_USER": .env
    chmod 600 .env
    fail ".env créé depuis .env.example : remplacer chaque CHANGE_ME, puis relancer ce script."
fi
chmod 600 .env
if grep -qE '^[A-Z_]+=CHANGE_ME$' .env; then
    fail ".env contient encore des CHANGE_ME : les remplacer, puis relancer ce script."
fi
docker compose config --quiet || fail "docker-compose.yml ou .env invalide."

bind_addr="$(grep -E '^COWRIE_BIND_ADDR=' .env | cut -d= -f2- || true)"
ssh_port="$(grep -E '^COWRIE_SSH_PORT=' .env | cut -d= -f2- || true)"
if [[ "$bind_addr" == "0.0.0.0" && "$ssh_port" == "22" ]]; then
    if ss -ltn 2>/dev/null | grep -qE '[:.]22\s'; then
        fail "le port 22 est déjà utilisé (sshd du Pi ?). Déplacer d'abord le vrai sshd sur un autre port, en accord avec le responsable réseau."
    fi
    log "Cowrie sera exposé sur 0.0.0.0:22 : vérifier que le Pi est bien dans le réseau isolé prévu."
fi

# 5. Service systemd
sed "s|@MIEL_DIR@|$REPO_DIR|g" deploy/systemd/miel.service > /etc/systemd/system/miel.service
systemctl daemon-reload
systemctl enable miel.service
log "service miel installé et activé au démarrage."

# 5b. Rapport journalier : venv Python sur l'hôte + timer systemd (06:00)
if [[ ! -x .venv/bin/python ]]; then
    log "création du venv Python pour le rapport journalier..."
    apt-get install -y python3-venv
    sudo -u "$TARGET_USER" python3 -m venv .venv
fi
sudo -u "$TARGET_USER" .venv/bin/pip install --quiet -r requirements.txt
for unit in miel-rapport.service miel-rapport.timer; do
    sed -e "s|@MIEL_DIR@|$REPO_DIR|g" -e "s|@MIEL_USER@|$TARGET_USER|g" \
        "deploy/systemd/$unit" > "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --now miel-rapport.timer
log "timer miel-rapport activé (rapport de la veille chaque jour à 06:00, dans reports/)."

# 6. Démarrage
log "construction et démarrage de la stack (plusieurs minutes au premier lancement)..."
systemctl start miel.service
docker compose ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
log "terminé. Commandes utiles : deploy/miel.sh status | logs | backup | diag"
