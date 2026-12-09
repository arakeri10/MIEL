"""Connexion PostgreSQL du pipeline (compte miel_app, variables POSTGRES_*)."""

from __future__ import annotations

import logging
import os

import psycopg

LOGGER = logging.getLogger(__name__)

CONNECT_TIMEOUT_SECONDS = 5


def connect() -> psycopg.Connection:
    """Ouvre une connexion à partir des variables POSTGRES_HOST/PORT/DB/USER/PASSWORD.

    La connexion est en autocommit : chaque écriture est encadrée explicitement
    par ``conn.transaction()`` (lot du pipeline, cache CTI), ce qui évite qu'une
    transaction reste ouverte entre deux tours de boucle.
    Lève psycopg.OperationalError si la base est injoignable.
    """
    conn = psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "miel"),
        user=os.getenv("POSTGRES_USER", "miel_app"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        application_name="miel-pipeline",
        autocommit=True,
    )
    LOGGER.info("Connecté à PostgreSQL (%s@%s/%s)", conn.info.user, conn.info.host, conn.info.dbname)
    return conn


def is_usable(conn: psycopg.Connection | None) -> bool:
    """Vrai si la connexion existe et n'a pas été coupée."""
    return conn is not None and not conn.closed and not conn.broken
