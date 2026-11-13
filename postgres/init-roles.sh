#!/usr/bin/env bash
# =============================================================================
# MIEL — Initialisation de la base PostgreSQL
# =============================================================================
#
# Rôle :
#   1. applique, dans l'ordre, les migrations de postgres/migrations/ qui ne sont
#      pas encore dans schema_migrations (001, puis 002, ...) ;
#   2. donne le droit de connexion et le mot de passe aux comptes miel_app
#      (pipeline) et miel_grafana (Grafana), à partir des variables d'environnement.
#
# Premier démarrage : l'image officielle postgres exécute automatiquement les
# scripts de /docker-entrypoint-initdb.d/ quand le volume de données est vide.
# Monter ce script et le dossier des migrations dans docker-compose.yml :
#     - ./postgres/init-roles.sh:/docker-entrypoint-initdb.d/init-roles.sh:ro
#     - ./postgres/migrations:/miel/migrations:ro
#
# Plus tard (nouvelle migration sur une base existante), relancer à la main :
#     docker compose exec postgres bash /docker-entrypoint-initdb.d/init-roles.sh
# Le script peut être relancé sans risque : il saute les migrations déjà appliquées.
#
# Variables d'environnement (fichier .env, jamais dans Git) :
#   POSTGRES_USER, POSTGRES_DB    compte admin (miel_admin) et base (miel)
#   MIEL_APP_PASSWORD             mot de passe de miel_app      (obligatoire)
#   MIEL_GRAFANA_PASSWORD         mot de passe de miel_grafana  (obligatoire)
#   MIEL_MIGRATIONS_DIR           dossier des migrations (défaut : /miel/migrations)
# =============================================================================

set -euo pipefail

MIGRATIONS_DIR="${MIEL_MIGRATIONS_DIR:-/miel/migrations}"
DB="${POSTGRES_DB:?POSTGRES_DB manquant}"
ADMIN="${POSTGRES_USER:?POSTGRES_USER manquant}"
: "${MIEL_APP_PASSWORD:?MIEL_APP_PASSWORD manquant (voir .env)}"
: "${MIEL_GRAFANA_PASSWORD:?MIEL_GRAFANA_PASSWORD manquant (voir .env)}"

# Sécurité : le compte admin ne doit pas être un compte applicatif, sinon le
# pipeline ou Grafana auraient tous les droits sur la base.
if [[ "$ADMIN" == "miel_app" || "$ADMIN" == "miel_grafana" ]]; then
    echo "[miel-init] ERREUR : POSTGRES_USER ne doit pas valoir $ADMIN (utiliser miel_admin)." >&2
    exit 1
fi

for pw_var in MIEL_APP_PASSWORD MIEL_GRAFANA_PASSWORD; do
    if [[ "${!pw_var}" == "changer_moi" ]]; then
        echo "[miel-init] ATTENTION : $pw_var vaut encore « changer_moi » (valeur d'exemple du .env)." >&2
    fi
done

psql_admin() {
    psql -v ON_ERROR_STOP=1 --no-psqlrc -q -U "$ADMIN" -d "$DB" "$@"
}

shopt -s nullglob
migrations=("$MIGRATIONS_DIR"/[0-9][0-9][0-9]_*.sql)
if (( ${#migrations[@]} == 0 )); then
    echo "[miel-init] ERREUR : aucune migration trouvée dans $MIGRATIONS_DIR." >&2
    exit 1
fi

# 1. Migrations (le glob les renvoie déjà triées : 001, 002, ...)
for file in "${migrations[@]}"; do
    version="$(basename "$file" | cut -c1-3)"
    # Avant la 001, la table schema_migrations n'existe pas encore.
    applied="non"
    if [[ "$(psql_admin -tA -c "SELECT to_regclass('public.schema_migrations') IS NOT NULL;")" == "t" ]]; then
        applied="$(psql_admin -tA -v v="$version" <<'SQL'
SELECT CASE WHEN EXISTS (SELECT 1 FROM schema_migrations WHERE version = :'v')
            THEN 'oui' ELSE 'non' END;
SQL
)"
    fi
    if [[ "$applied" == "oui" ]]; then
        echo "[miel-init] migration $version déjà appliquée, ignorée."
    else
        echo "[miel-init] application de $(basename "$file") ..."
        psql_admin -f "$file"
    fi
done

# 2. Comptes applicatifs : connexion autorisée + mot de passe venant du .env.
#    Les mots de passe passent par des variables psql (:'...') : pas d'injection SQL.
psql_admin -v app_pw="$MIEL_APP_PASSWORD" -v grafana_pw="$MIEL_GRAFANA_PASSWORD" <<'SQL'
ALTER ROLE miel_app     WITH LOGIN PASSWORD :'app_pw';
ALTER ROLE miel_grafana WITH LOGIN PASSWORD :'grafana_pw';
SQL

echo "[miel-init] base \"$DB\" prête. Migrations appliquées :"
psql_admin -c "SELECT version, description, applied_at FROM schema_migrations ORDER BY version;"
