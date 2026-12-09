#!/usr/bin/env bash
# =============================================================================
# MIEL — exploitation de la stack Docker Compose
# =============================================================================
# Usage : deploy/miel.sh <commande> [options]
#
#   up                 construit et démarre la stack, attend qu'elle soit saine
#   down               arrête la stack (les volumes et données sont conservés)
#   status             état et santé de chaque service
#   logs [service]     suit les logs (tous les services par défaut)
#   backup             sauvegarde la base (pg_dump) et les logs bruts Cowrie
#   restore <fichier>  restaure une sauvegarde .dump de la base (demande confirmation)
#   migrate            applique les nouvelles migrations SQL (sans risque si déjà faites)
#   update             sauvegarde, git pull, reconstruit, redémarre, migre
#   diag               rapport de diagnostic (sans secrets) à joindre à un ticket
#
# Fonctionne sur le Raspberry Pi (bash) et sous Windows (Git Bash).
# Variables optionnelles :
#   MIEL_COMPOSE_PROJECT  nom du projet Compose (défaut : miel)
#   MIEL_BACKUP_DIR       dossier des sauvegardes (défaut : <dépôt>/backups)
#   MIEL_BACKUP_KEEP      nombre de sauvegardes conservées (défaut : 7)
# =============================================================================

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT="${MIEL_COMPOSE_PROJECT:-miel}"
BACKUP_DIR="${MIEL_BACKUP_DIR:-$REPO_DIR/backups}"
BACKUP_KEEP="${MIEL_BACKUP_KEEP:-7}"
WAIT_TIMEOUT=300

cd "$REPO_DIR"

log()  { printf '[miel] %s\n' "$*"; }
fail() { printf '[miel] ERREUR : %s\n' "$*" >&2; exit 1; }
dc()   { docker compose -p "$PROJECT" "$@"; }

check_prereqs() {
    command -v docker >/dev/null 2>&1 || fail "docker introuvable (installer Docker, voir deploy/README.md)."
    docker info >/dev/null 2>&1 || fail "le démon Docker ne répond pas (Docker Desktop lancé ? utilisateur dans le groupe docker ?)."
    [[ -f .env ]] || fail ".env absent : cp .env.example .env, puis remplacer chaque CHANGE_ME."
    if grep -qE '^[A-Z_]+=CHANGE_ME$' .env; then
        fail ".env contient encore des CHANGE_ME : $(grep -E '^[A-Z_]+=CHANGE_ME$' .env | cut -d= -f1 | tr '\n' ' ')"
    fi
    dc config --quiet || fail "docker-compose.yml ou .env invalide (voir le message ci-dessus)."
}

cmd_up() {
    check_prereqs
    log "construction et démarrage (attente de l'état sain, ${WAIT_TIMEOUT} s max)..."
    dc up -d --build --wait --wait-timeout "$WAIT_TIMEOUT"
    cmd_status
}

cmd_down() {
    log "arrêt de la stack (volumes conservés)..."
    dc down
}

cmd_status() {
    dc ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
}

cmd_logs() {
    dc logs -f --tail 100 "$@"
}

prune_backups() {
    local pattern="$1"
    # Garde les BACKUP_KEEP plus récentes (les noms horodatés se trient par date).
    find "$BACKUP_DIR" -maxdepth 1 -name "$pattern" -type f | sort -r \
        | tail -n "+$((BACKUP_KEEP + 1))" | while read -r old; do
            log "suppression de l'ancienne sauvegarde $(basename "$old")"
            rm -f -- "$old"
        done
}

cmd_backup() {
    mkdir -p "$BACKUP_DIR"
    local stamp db_file logs_file
    stamp="$(date +%Y%m%d-%H%M%S)"
    db_file="$BACKUP_DIR/miel-db-$stamp.dump"
    logs_file="$BACKUP_DIR/miel-cowrie-logs-$stamp.tar.gz"

    [[ "$(dc ps --status running -q postgres)" ]] || fail "postgres n'est pas démarré (deploy/miel.sh up)."

    log "sauvegarde de la base -> $db_file"
    # $POSTGRES_* est développé dans le conteneur, pas sur l'hôte (apostrophes voulues).
    # shellcheck disable=SC2016
    dc exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' > "$db_file.part"
    mv "$db_file.part" "$db_file"

    # Logs bruts Cowrie = preuve d'origine des données : conteneur jetable sans
    # réseau, volume monté en lecture seule.
    log "sauvegarde des logs Cowrie -> $logs_file"
    docker run --rm --network none -v "${PROJECT}_cowrie-logs:/src:ro" --entrypoint tar \
        "${PROJECT}-pipeline" -czf - -C /src . > "$logs_file.part"
    mv "$logs_file.part" "$logs_file"

    prune_backups 'miel-db-*.dump'
    prune_backups 'miel-cowrie-logs-*.tar.gz'
    log "sauvegarde terminée ($(du -h "$db_file" | cut -f1) base, $(du -h "$logs_file" | cut -f1) logs)."
    log "ATTENTION : ces fichiers contiennent des données d'attaque (mots de passe tentés...) : ne pas les commiter."
}

cmd_restore() {
    local file="${1:-}" answer
    [[ -n "$file" && -f "$file" ]] || fail "usage : deploy/miel.sh restore <fichier.dump> (voir $BACKUP_DIR)"
    log "La base actuelle va être REMPLACÉE par $(basename "$file")."
    read -r -p "[miel] Taper 'oui' pour continuer : " answer
    [[ "$answer" == "oui" ]] || fail "restauration annulée."

    log "arrêt du pipeline pendant la restauration..."
    dc stop pipeline
    # shellcheck disable=SC2016
    dc exec -T postgres sh -c \
        'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --single-transaction --exit-on-error' < "$file"
    dc start pipeline
    log "restauration terminée."
    cmd_status
}

cmd_migrate() {
    log "application des migrations manquantes..."
    dc exec -T postgres bash /docker-entrypoint-initdb.d/init-roles.sh
}

cmd_update() {
    check_prereqs
    cmd_backup
    log "récupération du code (git pull --ff-only)..."
    git pull --ff-only
    cmd_up
    cmd_migrate
}

cmd_diag() {
    echo "===== MIEL diagnostic $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "--- dépôt";   git log -1 --format='%H %ad %s' --date=iso 2>/dev/null || true
    git status --short --untracked-files=no 2>/dev/null || true
    echo "--- hôte";    uname -a 2>/dev/null || true
    echo "--- docker";  docker version --format 'client {{.Client.Version}} / serveur {{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}' || true
    docker compose version || true
    echo "--- variables définies dans .env (noms seulement, jamais les valeurs)"
    [[ -f .env ]] && grep -oE '^[A-Z_]+=' .env | tr -d '=' | tr '\n' ' ' && echo
    echo "--- services"; cmd_status || true
    echo "--- santé"
    for service in cowrie pipeline postgres grafana; do
        local cid
        cid="$(dc ps -aq "$service" 2>/dev/null || true)"
        [[ -n "$cid" ]] || { echo "$service : absent"; continue; }
        docker inspect "$cid" --format "$service : {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}, redémarrages={{.RestartCount}}, démarré={{.State.StartedAt}}"
    done
    echo "--- disque";  docker system df || true
    echo "--- ressources"; docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}' || true
    for service in cowrie pipeline postgres grafana; do
        echo "--- 30 dernières lignes de logs : $service"
        dc logs --no-log-prefix --tail 30 "$service" 2>&1 || true
    done
}

usage() { sed -n '5,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

command="${1:-}"
[[ $# -gt 0 ]] && shift
case "$command" in
    up)      cmd_up ;;
    down)    cmd_down ;;
    status)  cmd_status ;;
    logs)    cmd_logs "$@" ;;
    backup)  cmd_backup ;;
    restore) cmd_restore "$@" ;;
    migrate) cmd_migrate ;;
    update)  cmd_update ;;
    diag)    cmd_diag ;;
    -h|--help|help|"") usage ;;
    *) usage; fail "commande inconnue : $command" ;;
esac
