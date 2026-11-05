-- Schéma FACTICE de labo, calqué sur les besoins du plan Grafana/reporting.
-- Ce n'est PAS le schéma de l'équipe (propriété du responsable BDD) : quand il
-- arrivera, on ne changera que les requêtes SQL des panels.

-- 1. Événements bruts capturés par Cowrie (une ligne = une action d'un attaquant)
CREATE TABLE events (
    id          bigserial PRIMARY KEY,
    event_ts    timestamptz NOT NULL,                 -- moment de la capture
    inserted_at timestamptz NOT NULL DEFAULT now(),   -- moment de l'écriture en base
    session_id  text        NOT NULL,
    src_ip      inet        NOT NULL,
    event_type  text        NOT NULL,                 -- connect | login | command | download
    username    text,
    password    text,                                 -- EN CLAIR : jamais exposé à Grafana
    success     boolean,
    command     text,
    url         text,
    sha256      text
);
CREATE INDEX events_event_ts_idx ON events (event_ts);
CREATE INDEX events_src_ip_ts_idx ON events (src_ip, event_ts);

-- 2. Observables extraits (IP, URL, SHA-256)
CREATE TABLE observables (
    id         bigserial PRIMARY KEY,
    type       text   NOT NULL,                       -- ip | url | sha256
    value      text   NOT NULL,
    count      integer NOT NULL DEFAULT 1,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    UNIQUE (type, value)
);

-- 3. Enrichissements AbuseIPDB / VirusTotal
CREATE TABLE enrichments (
    id            bigserial PRIMARY KEY,
    observable_id bigint NOT NULL REFERENCES observables(id),
    source        text   NOT NULL,                    -- abuseipdb | virustotal
    score         integer,                            -- 0-100 (AbuseIPDB)
    country_code  char(2),
    isp           text,
    vt_detections integer,
    tags          text[],
    status        text   NOT NULL,                    -- enriched | unknown | pending | quota | error
    enriched_at   timestamptz
);
CREATE INDEX enrichments_status_idx ON enrichments (status);

-- 4. IoCs qualifiés
CREATE TABLE iocs (
    id            bigserial PRIMARY KEY,
    observable_id bigint NOT NULL REFERENCES observables(id),
    verdict       text   NOT NULL,                    -- malveillant | suspect | inconnu
    score         integer,
    rule          text,
    rules_version text,
    qualified_at  timestamptz NOT NULL
);
CREATE INDEX iocs_qualified_at_idx ON iocs (qualified_at);

-- Vues pour Grafana (et plus tard pour le rapport) : seul endroit où l'on masque.
-- EF-26 : le mot de passe n'apparaît que masqué (2 premiers caractères + ****).
CREATE VIEW v_events AS
SELECT id, event_ts, inserted_at, session_id, src_ip, event_type, username,
       CASE WHEN password IS NULL THEN NULL
            ELSE left(password, 2) || '****' END AS password_masked,
       success, command, url, sha256
FROM events;

CREATE VIEW v_iocs AS
SELECT i.id, i.qualified_at, o.type, o.value, i.verdict, i.score, i.rule, i.rules_version
FROM iocs i JOIN observables o ON o.id = i.observable_id;

-- Utilisateur en lecture seule : SELECT sur les vues uniquement, jamais sur les tables.
CREATE ROLE grafana_ro LOGIN PASSWORD 'grafana_ro_pwd';
GRANT SELECT ON v_events, v_iocs TO grafana_ro;
