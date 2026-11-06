-- =============================================================================
-- MIEL — Migration 001 : schéma initial (MVP, sans enrichissement)
-- =============================================================================
--
-- Contenu :
--   * tables      : sessions, events, observables, event_observables,
--                   behavioral_artifacts, ingestion_checkpoints, schema_migrations
--   * triggers    : compteurs maintenus automatiquement
--                   (sessions.event_count, observables.occurrences, first/last_seen)
--   * fonction    : link_observable() — rattache un observable à un événement
--                   (création si besoin, sans doublon)
--   * vues        : interface stable pour Grafana (docs/contracts/database-to-grafana.md)
--   * rôles       : miel_app (pipeline, lecture/écriture des données)
--                   miel_grafana (lecture seule des vues grafana_*)
--
-- Les tables d'enrichissement, de qualification et d'IoCs arrivent en migration 002.
-- Les vues grafana_iocs et grafana_enrichment_status existent déjà (vides) pour
-- que les dashboards puissent être construits dès le MVP.
--
-- Cible   : PostgreSQL 15 ou plus récent (testé sur PostgreSQL 16).
-- Lancer  : psql -v ON_ERROR_STOP=1 -U <admin> -d miel -f 001_initial_schema.sql
-- Le script s'exécute dans une seule transaction : en cas d'erreur, rien n'est appliqué.
-- Documentation : database/schema/SCHEMA.md
-- =============================================================================

BEGIN;

SET LOCAL search_path = public;

-- Garde-fou : refuser une seconde application de la migration.
DO $$
BEGIN
    IF to_regclass('public.schema_migrations') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '001') THEN
            RAISE EXCEPTION 'La migration 001 est déjà appliquée sur cette base.';
        END IF;
    END IF;
END
$$;


-- -----------------------------------------------------------------------------
-- 1. Rôles et droits de connexion
-- -----------------------------------------------------------------------------
-- Les rôles sont créés sans mot de passe (NOLOGIN). Le mot de passe et le droit
-- de connexion sont donnés au déploiement, à partir de variables d'environnement
-- (jamais dans Git) :
--   ALTER ROLE miel_app     WITH LOGIN PASSWORD '...';
--   ALTER ROLE miel_grafana WITH LOGIN PASSWORD '...';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'miel_app') THEN
        CREATE ROLE miel_app NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'miel_grafana') THEN
        CREATE ROLE miel_grafana NOLOGIN;
    END IF;

    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO miel_app, miel_grafana', current_database());
END
$$;

-- Grafana : sessions en lecture seule et requêtes bornées dans le temps.
ALTER ROLE miel_grafana SET default_transaction_read_only = on;
ALTER ROLE miel_grafana SET statement_timeout = '15s';

-- Personne d'autre que le propriétaire ne crée d'objets dans le schéma public
-- (déjà le cas par défaut depuis PostgreSQL 15).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO miel_app, miel_grafana;


-- -----------------------------------------------------------------------------
-- 2. Suivi des migrations
-- -----------------------------------------------------------------------------

CREATE TABLE schema_migrations (
    version      text        NOT NULL,
    description  text        NOT NULL,
    applied_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT schema_migrations_pkey PRIMARY KEY (version)
);

COMMENT ON TABLE schema_migrations IS
    'Migrations appliquées sur la base (une ligne par fichier de database/migrations/).';


-- -----------------------------------------------------------------------------
-- 3. Sessions
-- -----------------------------------------------------------------------------

CREATE TABLE sessions (
    sensor          text        NOT NULL,
    session_id      text        NOT NULL,
    protocol        text,
    src_ip          inet        NOT NULL,
    src_port        integer,
    dst_ip          inet,
    dst_port        integer,
    client_version  text,
    started_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    last_event_at   timestamptz,
    event_count     integer     NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT sessions_pkey PRIMARY KEY (sensor, session_id),
    CONSTRAINT sessions_sensor_chk      CHECK (sensor ~ '^[a-z][a-z0-9_-]*$'),
    CONSTRAINT sessions_session_id_chk  CHECK (session_id <> ''),
    CONSTRAINT sessions_protocol_chk    CHECK (protocol ~ '^[a-z][a-z0-9_-]*$'),
    CONSTRAINT sessions_src_port_chk    CHECK (src_port BETWEEN 0 AND 65535),
    CONSTRAINT sessions_dst_port_chk    CHECK (dst_port BETWEEN 0 AND 65535),
    CONSTRAINT sessions_dates_chk       CHECK (ended_at IS NULL OR ended_at >= started_at),
    CONSTRAINT sessions_event_count_chk CHECK (event_count >= 0)
);

CREATE INDEX sessions_src_ip_idx     ON sessions (src_ip);
CREATE INDEX sessions_started_at_idx ON sessions (started_at);

COMMENT ON TABLE sessions IS
    'Une session = une connexion d''un attaquant au honeypot (EF-02). Clé : (sensor, session_id).';
COMMENT ON COLUMN sessions.sensor IS
    'Source de la session : ''cowrie'' (phase 2 : ''dionaea''…).';
COMMENT ON COLUMN sessions.session_id IS
    'Identifiant de session fourni par le honeypot (champ "session" de Cowrie).';
COMMENT ON COLUMN sessions.protocol IS
    'Protocole leurre : ''ssh'' ou ''telnet'' (renseigné depuis l''événement session_connect).';
COMMENT ON COLUMN sessions.dst_port IS
    'Port du honeypot visé, renseigné depuis session_connect (pas depuis direct-tcpip).';
COMMENT ON COLUMN sessions.client_version IS
    'Version du client SSH annoncée (événement client_version).';
COMMENT ON COLUMN sessions.started_at IS
    'Début de session ; corrigé automatiquement si un événement plus ancien arrive.';
COMMENT ON COLUMN sessions.ended_at IS
    'Fin de session (événement session_closed) ; NULL si la session est en cours ou incomplète.';
COMMENT ON COLUMN sessions.last_event_at IS
    'Date du dernier événement de la session (maintenue par trigger).';
COMMENT ON COLUMN sessions.event_count IS
    'Nombre d''événements de la session (maintenu par trigger, ne pas modifier à la main).';


-- -----------------------------------------------------------------------------
-- 4. Événements
-- -----------------------------------------------------------------------------

CREATE TABLE events (
    event_id           bigint      GENERATED ALWAYS AS IDENTITY,
    event_uid          text        NOT NULL,
    sensor             text        NOT NULL,
    session_id         text        NOT NULL,
    event_type         text        NOT NULL,
    source_event_type  text        NOT NULL,
    occurred_at        timestamptz NOT NULL,
    raw_event          jsonb,
    created_at         timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT events_pkey          PRIMARY KEY (event_id),
    CONSTRAINT events_event_uid_key UNIQUE (event_uid),
    CONSTRAINT events_session_fkey  FOREIGN KEY (sensor, session_id)
        REFERENCES sessions (sensor, session_id) ON DELETE CASCADE,
    CONSTRAINT events_event_uid_chk CHECK (event_uid <> ''),
    CONSTRAINT events_event_type_chk CHECK (event_type IN (
        'session_connect', 'session_closed',
        'client_version', 'client_kex', 'client_fingerprint',
        'login_failed', 'login_success',
        'command_input', 'command_failed',
        'file_download', 'file_download_failed', 'file_upload',
        'direct_tcpip_request',
        'other')),
    CONSTRAINT events_source_event_type_chk CHECK (source_event_type <> ''),
    CONSTRAINT events_raw_event_chk CHECK (raw_event IS NULL OR jsonb_typeof(raw_event) = 'object')
);

CREATE INDEX events_occurred_at_idx      ON events (occurred_at);
CREATE INDEX events_session_idx          ON events (sensor, session_id, occurred_at);
CREATE INDEX events_type_occurred_at_idx ON events (event_type, occurred_at);

COMMENT ON TABLE events IS
    'Historique complet et horodaté des événements du honeypot (EF-22). Une ligne par événement, jamais modifiée.';
COMMENT ON COLUMN events.event_uid IS
    'Identifiant stable calculé par le pipeline (recommandé : SHA-256 de "<sensor>:<ligne JSON>"). UNIQUE : garantit l''idempotence.';
COMMENT ON COLUMN events.event_type IS
    'Type normalisé (liste fermée, voir contrainte events_event_type_chk et SCHEMA.md).';
COMMENT ON COLUMN events.source_event_type IS
    'Type d''origine fourni par le honeypot (champ "eventid" de Cowrie, ex. cowrie.login.failed).';
COMMENT ON COLUMN events.occurred_at IS
    'Date de l''événement selon le honeypot (champ "timestamp", UTC).';
COMMENT ON COLUMN events.raw_event IS
    'Événement brut (JSON). Peut contenir des mots de passe : jamais exposé à Grafana.';
COMMENT ON COLUMN events.created_at IS
    'Date d''insertion en base ; created_at - occurred_at = latence de collecte (EF-09).';


-- -----------------------------------------------------------------------------
-- 5. Observables (IP, URL, SHA-256) — dédupliqués
-- -----------------------------------------------------------------------------

CREATE TABLE observables (
    observable_id     bigint      GENERATED ALWAYS AS IDENTITY,
    type              text        NOT NULL,
    value             text        NOT NULL,
    normalized_value  text        NOT NULL,
    first_seen        timestamptz NOT NULL,
    last_seen         timestamptz NOT NULL,
    occurrences       bigint      NOT NULL DEFAULT 0,
    created_at        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT observables_pkey           PRIMARY KEY (observable_id),
    CONSTRAINT observables_type_value_key UNIQUE (type, normalized_value),
    CONSTRAINT observables_type_chk       CHECK (type IN ('ip', 'url', 'sha256')),
    CONSTRAINT observables_value_chk      CHECK (value <> '' AND normalized_value <> ''),
    -- Forme canonique imposée pour que la déduplication soit fiable.
    -- (CASE garantit que la conversion en inet n'est tentée que pour les IP.)
    CONSTRAINT observables_ip_chk         CHECK (CASE WHEN type = 'ip'
                                                      THEN normalized_value = host(normalized_value::inet)
                                                      ELSE true END),
    CONSTRAINT observables_sha256_chk     CHECK (type <> 'sha256'
                                                 OR normalized_value ~ '^[0-9a-f]{64}$'),
    CONSTRAINT observables_url_chk        CHECK (type <> 'url'
                                                 OR (normalized_value ~ '^[a-z][a-z0-9+.-]*://'
                                                     AND length(normalized_value) <= 2048)),
    CONSTRAINT observables_seen_chk       CHECK (last_seen >= first_seen),
    CONSTRAINT observables_occurrences_chk CHECK (occurrences >= 0)
);

CREATE INDEX observables_type_first_seen_idx ON observables (type, first_seen);

COMMENT ON TABLE observables IS
    'Observables dédupliqués : une ligne par (type, valeur normalisée), avec compteur et dates (EF-08). Enrichis en migration 002.';
COMMENT ON COLUMN observables.type IS
    'ip | url | sha256 (correspondance MISP : ip-src, url, sha256).';
COMMENT ON COLUMN observables.value IS
    'Valeur telle qu''observée la première fois.';
COMMENT ON COLUMN observables.normalized_value IS
    'Valeur canonique (IP au format de host(inet), SHA-256 en minuscules, URL avec schéma). Sert à la déduplication.';
COMMENT ON COLUMN observables.occurrences IS
    'Nombre d''événements où l''observable apparaît (maintenu par trigger). Conservé après purge des événements.';


-- -----------------------------------------------------------------------------
-- 6. Liaison événements <-> observables (plusieurs-à-plusieurs)
-- -----------------------------------------------------------------------------

CREATE TABLE event_observables (
    event_id       bigint NOT NULL,
    observable_id  bigint NOT NULL,

    CONSTRAINT event_observables_pkey PRIMARY KEY (event_id, observable_id),
    CONSTRAINT event_observables_event_fkey FOREIGN KEY (event_id)
        REFERENCES events (event_id) ON DELETE CASCADE,
    CONSTRAINT event_observables_observable_fkey FOREIGN KEY (observable_id)
        REFERENCES observables (observable_id)
);

CREATE INDEX event_observables_observable_idx ON event_observables (observable_id);

COMMENT ON TABLE event_observables IS
    'Dans quels événements apparaît chaque observable. Un observable partagé par plusieurs événements reste une seule ligne dans observables.';


-- -----------------------------------------------------------------------------
-- 7. Artefacts comportementaux (identifiants, mots de passe, commandes…)
-- -----------------------------------------------------------------------------

CREATE TABLE behavioral_artifacts (
    artifact_id  bigint      GENERATED ALWAYS AS IDENTITY,
    event_id     bigint      NOT NULL,
    type         text        NOT NULL,
    value        text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT behavioral_artifacts_pkey PRIMARY KEY (artifact_id),
    CONSTRAINT behavioral_artifacts_event_fkey FOREIGN KEY (event_id)
        REFERENCES events (event_id) ON DELETE CASCADE,
    CONSTRAINT behavioral_artifacts_type_chk CHECK (type IN (
        'username', 'password_attempt', 'command', 'file_path', 'download_tool'))
);

-- Unicité sur une empreinte de la valeur (une commande peut dépasser la taille
-- maximale d'une entrée d'index B-tree). Sert aussi d'index sur event_id.
CREATE UNIQUE INDEX behavioral_artifacts_event_type_value_key
    ON behavioral_artifacts (event_id, type, md5(value));

COMMENT ON TABLE behavioral_artifacts IS
    'Traces d''actions de l''attaquant, conservées pour l''analyse mais jamais enrichies (CDC §3.3).';
COMMENT ON COLUMN behavioral_artifacts.type IS
    'username | password_attempt | command | file_path | download_tool.';
COMMENT ON COLUMN behavioral_artifacts.value IS
    'Valeur brute. Les mots de passe ne sont exposés à Grafana que masqués (EF-26).';


-- -----------------------------------------------------------------------------
-- 8. Position de lecture du pipeline (optionnel)
-- -----------------------------------------------------------------------------

CREATE TABLE ingestion_checkpoints (
    source          text        NOT NULL,
    file_path       text        NOT NULL,
    file_inode      bigint,
    byte_offset     bigint      NOT NULL DEFAULT 0,
    last_event_uid  text,
    updated_at      timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ingestion_checkpoints_pkey PRIMARY KEY (source),
    CONSTRAINT ingestion_checkpoints_offset_chk CHECK (byte_offset >= 0)
);

COMMENT ON TABLE ingestion_checkpoints IS
    'Position de lecture du journal, si le pipeline choisit de la stocker en base (mise à jour dans la même transaction que les insertions = reprise sans perte ni doublon, ENF-16).';


-- -----------------------------------------------------------------------------
-- 9. Compteurs maintenus par triggers
-- -----------------------------------------------------------------------------
-- Les triggers ne se déclenchent que pour les lignes réellement insérées :
-- un doublon ignoré par ON CONFLICT DO NOTHING ne fausse donc aucun compteur.

CREATE FUNCTION trg_events_update_session() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.sessions
       SET event_count   = event_count + 1,
           started_at    = LEAST(started_at, NEW.occurred_at),
           last_event_at = GREATEST(last_event_at, NEW.occurred_at)
     WHERE sensor = NEW.sensor
       AND session_id = NEW.session_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER events_update_session
    AFTER INSERT ON events
    FOR EACH ROW EXECUTE FUNCTION trg_events_update_session();

CREATE FUNCTION trg_event_observables_update_observable() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_occurred_at timestamptz;
BEGIN
    SELECT occurred_at INTO v_occurred_at
      FROM public.events
     WHERE event_id = NEW.event_id;

    UPDATE public.observables
       SET occurrences = occurrences + 1,
           first_seen  = LEAST(first_seen, v_occurred_at),
           last_seen   = GREATEST(last_seen, v_occurred_at)
     WHERE observable_id = NEW.observable_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER event_observables_update_observable
    AFTER INSERT ON event_observables
    FOR EACH ROW EXECUTE FUNCTION trg_event_observables_update_observable();


-- -----------------------------------------------------------------------------
-- 10. Fonction d'écriture pour le pipeline
-- -----------------------------------------------------------------------------

CREATE FUNCTION link_observable(
    p_event_id          bigint,
    p_type              text,
    p_value             text,
    p_normalized_value  text
) RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
    v_observable_id  bigint;
    v_occurred_at    timestamptz;
BEGIN
    SELECT occurred_at INTO v_occurred_at
      FROM public.events
     WHERE event_id = p_event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'link_observable : événement % introuvable', p_event_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    -- 1. Retrouver l'observable, ou le créer s'il est nouveau.
    SELECT observable_id INTO v_observable_id
      FROM public.observables
     WHERE type = p_type
       AND normalized_value = p_normalized_value;

    IF NOT FOUND THEN
        INSERT INTO public.observables (type, value, normalized_value, first_seen, last_seen)
        VALUES (p_type, p_value, p_normalized_value, v_occurred_at, v_occurred_at)
        ON CONFLICT (type, normalized_value) DO NOTHING
        RETURNING observable_id INTO v_observable_id;

        IF v_observable_id IS NULL THEN
            -- Créé entre-temps par une autre transaction.
            SELECT observable_id INTO v_observable_id
              FROM public.observables
             WHERE type = p_type
               AND normalized_value = p_normalized_value;
        END IF;
    END IF;

    -- 2. Créer le lien ; s'il existe déjà, rien ne change (idempotent).
    INSERT INTO public.event_observables (event_id, observable_id)
    VALUES (p_event_id, v_observable_id)
    ON CONFLICT DO NOTHING;

    RETURN v_observable_id;
END
$$;

COMMENT ON FUNCTION link_observable(bigint, text, text, text) IS
    'Rattache un observable à un événement : le crée s''il est nouveau, ne crée jamais de doublon, met à jour occurrences/first_seen/last_seen. Renvoie observable_id.';


-- -----------------------------------------------------------------------------
-- 11. Fonctions d'affichage (masquage pour Grafana)
-- -----------------------------------------------------------------------------

CREATE FUNCTION mask_secret(p_secret text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN p_secret IS NULL          THEN NULL
        WHEN length(p_secret) <= 4     THEN repeat('*', length(p_secret))
        ELSE left(p_secret, 1)
             || repeat('*', least(length(p_secret) - 2, 10))
             || right(p_secret, 1)
    END
$$;

COMMENT ON FUNCTION mask_secret(text) IS
    'Masque un secret pour l''affichage : premier et dernier caractères seulement (rien au-delà de 4 caractères ou moins).';

CREATE FUNCTION password_category(p_secret text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN p_secret IS NULL                 THEN NULL
        WHEN p_secret = ''                    THEN 'empty'
        WHEN p_secret ~ '^[0-9]+$'            THEN 'digits'
        WHEN p_secret ~ '^[a-z]+$'            THEN 'lowercase'
        WHEN p_secret ~ '^[A-Za-z]+$'         THEN 'letters'
        WHEN p_secret ~ '^[A-Za-z0-9]+$'      THEN 'alphanumeric'
        ELSE 'with_symbols'
    END
$$;

COMMENT ON FUNCTION password_category(text) IS
    'Catégorie d''un mot de passe tenté, pour les statistiques sans révéler la valeur.';

CREATE FUNCTION truncate_for_display(p_text text, p_max_length integer DEFAULT 200) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN length(p_text) > p_max_length THEN left(p_text, p_max_length - 1) || '…'
        ELSE p_text
    END
$$;

COMMENT ON FUNCTION truncate_for_display(text, integer) IS
    'Tronque un texte long (ex. commande) pour l''affichage ; la valeur complète reste en base.';


-- -----------------------------------------------------------------------------
-- 12. Vues pour Grafana (interface stable)
-- -----------------------------------------------------------------------------
-- Grafana ne lit QUE ces vues (jamais les tables). Les tables internes peuvent
-- évoluer tant que les colonnes des vues restent compatibles.

-- 12.1 Timeline et volume d'attaques (contrat §4)
CREATE VIEW grafana_attack_events AS
SELECT e.occurred_at    AS time,
       e.event_type,
       e.session_id,
       host(s.src_ip)   AS src_ip,
       s.dst_port,
       e.sensor
  FROM public.events e
  JOIN public.sessions s
    ON s.sensor = e.sensor
   AND s.session_id = e.session_id;

COMMENT ON VIEW grafana_attack_events IS
    'Un événement par ligne, avec sa date (colonne time) : timeline, volume par minute/heure/jour.';

-- 12.2 Top IP sources (contrat §5) — colonnes CTI renseignées en migration 002
CREATE VIEW grafana_source_ips AS
SELECT host(s.src_ip)           AS src_ip,
       min(s.started_at)        AS first_seen,
       max(s.last_event_at)     AS last_seen,
       sum(s.event_count)::bigint AS event_count,
       count(*)::bigint         AS session_count,
       NULL::text               AS classification,
       NULL::integer            AS abuseipdb_score,
       NULL::integer            AS virustotal_detections,
       NULL::text               AS country_code
  FROM public.sessions s
 GROUP BY s.src_ip;

COMMENT ON VIEW grafana_source_ips IS
    'Une ligne par IP source. classification, abuseipdb_score, virustotal_detections et country_code restent NULL jusqu''à la migration 002.';

-- 12.3 Tentatives de connexion, une par ligne (filtrable par période)
CREATE VIEW grafana_login_attempts AS
SELECT e.occurred_at                   AS time,
       e.session_id,
       host(s.src_ip)                  AS src_ip,
       u.value                         AS username,
       mask_secret(p.value)            AS password_masked,
       length(p.value)                 AS password_length,
       password_category(p.value)      AS password_category,
       (e.event_type = 'login_success') AS success
  FROM public.events e
  JOIN public.sessions s
    ON s.sensor = e.sensor
   AND s.session_id = e.session_id
  LEFT JOIN public.behavioral_artifacts u
    ON u.event_id = e.event_id AND u.type = 'username'
  LEFT JOIN public.behavioral_artifacts p
    ON p.event_id = e.event_id AND p.type = 'password_attempt'
 WHERE e.event_type IN ('login_failed', 'login_success');

COMMENT ON VIEW grafana_login_attempts IS
    'Une tentative de connexion par ligne ; le mot de passe n''apparaît que masqué (EF-26).';

-- 12.4 Statistiques des identifiants, sur tout l'historique (contrat §8)
CREATE VIEW grafana_credentials_stats AS
SELECT u.value               AS username,
       count(*)::bigint      AS attempt_count,
       min(e.occurred_at)    AS first_seen,
       max(e.occurred_at)    AS last_seen
  FROM public.behavioral_artifacts u
  JOIN public.events e ON e.event_id = u.event_id
 WHERE u.type = 'username'
 GROUP BY u.value;

COMMENT ON VIEW grafana_credentials_stats IS
    'Identifiants les plus tentés sur tout l''historique. Pour une période donnée, utiliser grafana_login_attempts.';

-- 12.5 Commandes, une par ligne (filtrable par période)
CREATE VIEW grafana_commands AS
SELECT e.occurred_at                   AS time,
       e.session_id,
       host(s.src_ip)                  AS src_ip,
       truncate_for_display(c.value)   AS command
  FROM public.behavioral_artifacts c
  JOIN public.events e
    ON e.event_id = c.event_id
  JOIN public.sessions s
    ON s.sensor = e.sensor
   AND s.session_id = e.session_id
 WHERE c.type = 'command';

COMMENT ON VIEW grafana_commands IS
    'Une commande saisie par ligne (tronquée à 200 caractères pour l''affichage).';

-- 12.6 Statistiques des commandes, sur tout l'historique (contrat §9)
CREATE VIEW grafana_commands_stats AS
SELECT truncate_for_display(c.value) AS command,
       count(*)::bigint              AS count,
       min(e.occurred_at)            AS first_seen,
       max(e.occurred_at)            AS last_seen
  FROM public.behavioral_artifacts c
  JOIN public.events e ON e.event_id = c.event_id
 WHERE c.type = 'command'
 GROUP BY c.value;

COMMENT ON VIEW grafana_commands_stats IS
    'Commandes les plus fréquentes sur tout l''historique. Pour une période donnée, utiliser grafana_commands.';

-- 12.7 Derniers IoCs (contrat §6) — vide jusqu'à la migration 002
CREATE VIEW grafana_iocs AS
SELECT NULL::bigint       AS ioc_id,
       NULL::text         AS observable_type,
       NULL::text         AS observable_value,
       NULL::text         AS classification,
       NULL::integer      AS confidence,
       NULL::text         AS rule_id,
       NULL::text         AS rule_version,
       NULL::timestamptz  AS first_seen,
       NULL::timestamptz  AS last_seen,
       NULL::timestamptz  AS qualified_at
 WHERE false;

COMMENT ON VIEW grafana_iocs IS
    'Interface réservée : vide jusqu''à la migration 002 (qualification et IoCs).';

-- 12.8 État de la file d'enrichissement (contrat §7) — vide jusqu'à la migration 002
CREATE VIEW grafana_enrichment_status AS
SELECT NULL::text         AS provider,
       NULL::text         AS status,
       NULL::bigint       AS count,
       NULL::timestamptz  AS oldest_pending_at
 WHERE false;

COMMENT ON VIEW grafana_enrichment_status IS
    'Interface réservée : vide jusqu''à la migration 002 (enrichissements).';


-- -----------------------------------------------------------------------------
-- 13. Droits sur les objets
-- -----------------------------------------------------------------------------

-- Pipeline / reporting : lecture et écriture des données, pas de suppression ni de DDL.
GRANT SELECT, INSERT, UPDATE ON
    sessions, events, observables, event_observables,
    behavioral_artifacts, ingestion_checkpoints
TO miel_app;
GRANT SELECT ON schema_migrations TO miel_app;

REVOKE EXECUTE ON FUNCTION link_observable(bigint, text, text, text) FROM PUBLIC;
GRANT  EXECUTE ON FUNCTION link_observable(bigint, text, text, text) TO miel_app;

-- Grafana : uniquement les vues (le rapport journalier peut aussi s'en servir).
GRANT SELECT ON
    grafana_attack_events, grafana_source_ips, grafana_login_attempts,
    grafana_credentials_stats, grafana_commands, grafana_commands_stats,
    grafana_iocs, grafana_enrichment_status
TO miel_grafana, miel_app;


-- -----------------------------------------------------------------------------
-- 14. Enregistrement de la migration
-- -----------------------------------------------------------------------------

INSERT INTO schema_migrations (version, description)
VALUES ('001', 'Schéma initial : sessions, événements, observables, artefacts, vues Grafana, rôles');

COMMIT;
