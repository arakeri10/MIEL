# database/init — démarrage automatique de la base

`01_miel_init.sh` prépare la base MIEL tout seul au **premier démarrage** du conteneur PostgreSQL (volume vide) :

1. il applique les migrations de `database/migrations/` dans l'ordre (001, 002, ...), en sautant celles déjà présentes dans `schema_migrations` ;
2. il active les comptes `miel_app` (pipeline) et `miel_grafana` (Grafana) avec les mots de passe du `.env`.

## Service `db` à mettre dans docker-compose.yml

```yaml
services:
  db:
    image: postgres:16
    restart: unless-stopped
    environment:
      POSTGRES_USER: ${POSTGRES_USER}          # miel_admin, jamais miel_app
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      POSTGRES_DB: ${POSTGRES_DB}              # miel
      MIEL_APP_PASSWORD: ${MIEL_APP_PASSWORD}
      MIEL_GRAFANA_PASSWORD: ${MIEL_GRAFANA_PASSWORD}
    volumes:
      - ./database/init:/docker-entrypoint-initdb.d:ro
      - ./database/migrations:/miel/migrations:ro
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U $${POSTGRES_USER} -d $${POSTGRES_DB}"]
      interval: 5s
      retries: 20
    # Pas de "ports:" : la base n'est jamais exposée (ENF-07).
    # Le pipeline et Grafana la joignent par le réseau Docker interne, hôte "db".

volumes:
  pgdata:
```

Le pipeline et Grafana attendent la base avec `depends_on: { db: { condition: service_healthy } }`.

## .env (jamais dans Git)

Voir `.env.example` à la racine du dépôt.

## Appliquer une nouvelle migration (ex. 002) sur une base existante

```bash
docker compose exec db bash /docker-entrypoint-initdb.d/01_miel_init.sh
```

Le script peut être relancé autant de fois qu'on veut : il ignore les migrations déjà appliquées.

## Lancer les tests (sur une base de test)

```bash
docker compose exec db psql -v ON_ERROR_STOP=1 -U miel_admin -d miel_test -f /chemin/vers/test_001_initial_schema.sql
```

## Points d'attention

- Le script doit rester **exécutable** (`git update-index --chmod=+x database/init/01_miel_init.sh`), sinon l'image le lance en `source` au lieu de l'exécuter.
- Les scripts d'init ne tournent **que si le volume est vide**. Pour repartir de zéro en test : `docker compose down -v` (efface toutes les données).
- Le conteneur s'arrête avec une erreur claire si `MIEL_APP_PASSWORD` ou `MIEL_GRAFANA_PASSWORD` manque, ou si `POSTGRES_USER` vaut `miel_app`.

## Lancer la base depuis Python

`database/miel_db.py` démarre la base, applique les migrations manquantes (même si le volume existait déjà), charge des données de démo, exporte/réimporte en CSV et lance les tests. Voir `python database/miel_db.py --help` et `database/SOUTENANCE.md`.
