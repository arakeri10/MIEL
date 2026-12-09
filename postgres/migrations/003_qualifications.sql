-- =============================================================================
-- MIEL — Migration 003 : qualifications des observables
-- =============================================================================
--
-- Contenu :
--   * table  : qualifications — dernière qualification de chaque observable
--              (type, valeur normalisée) pour chaque version de règle. Le pipeline
--              les calcule (app/qualification/qualification.py) à partir des
--              enrichissements ; elles sont ici conservées au lieu d'être jetées.
--              Une requalification met la ligne à jour (INSERT ... ON CONFLICT DO UPDATE),
--              jamais de suppression. Changer rule_version crée une nouvelle ligne :
--              une qualification reste explicable avec la règle qui l'a produite.
--   * vues   : grafana_iocs (IoCs malicious/suspicious) et grafana_source_ips
--              (classification, scores AbuseIPDB / VirusTotal, pays) sont remplies ;
--              leurs colonnes ne changent pas, les dashboards n'ont rien à modifier.
--   * droits : miel_app lit et écrit (pas de DELETE, comme les autres tables).
--
-- Jointure avec observables : (type, normalized_value), comme enrichments (002).
-- Écrite par : app/database/writer.py.
--
-- Cible   : PostgreSQL 15 ou plus récent.
-- Lancer  : psql -v ON_ERROR_STOP=1 -U <admin> -d miel -f 003_qualifications.sql
-- Le script s'exécute dans une seule transaction : en cas d'erreur, rien n'est appliqué.
-- =============================================================================

BEGIN;

SET LOCAL search_path = public;

-- Garde-fou : refuser une seconde application de la migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '003') THEN
        RAISE EXCEPTION 'La migration 003 est déjà appliquée sur cette base.';
    END IF;
END
$$;


-- -----------------------------------------------------------------------------
-- 1. Qualifications
-- -----------------------------------------------------------------------------

CREATE TABLE qualifications (
    observable_type   text        NOT NULL,
    normalized_value  text        NOT NULL,
    rule_id           text        NOT NULL,
    rule_version      text        NOT NULL,
    classification    text        NOT NULL,
    reason            text        NOT NULL,
    evidence          jsonb       NOT NULL DEFAULT '{}'::jsonb,
    qualified_at      timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT qualifications_pkey PRIMARY KEY (observable_type, normalized_value, rule_id, rule_version),
    CONSTRAINT qualifications_type_chk           CHECK (observable_type IN ('ip', 'url', 'sha256')),
    CONSTRAINT qualifications_value_chk          CHECK (normalized_value <> ''),
    CONSTRAINT qualifications_rule_chk           CHECK (rule_id <> '' AND rule_version <> ''),
    CONSTRAINT qualifications_classification_chk CHECK (classification IN ('malicious', 'suspicious', 'unknown')),
    CONSTRAINT qualifications_evidence_chk       CHECK (jsonb_typeof(evidence) = 'object')
);

CREATE INDEX qualifications_classification_idx ON qualifications (classification, qualified_at);

COMMENT ON TABLE qualifications IS
    'Dernière qualification par (type, valeur normalisée, règle, version de règle). Écrite par le pipeline ; source des IoCs.';
COMMENT ON COLUMN qualifications.observable_type IS
    'ip | url | sha256, comme observables.type.';
COMMENT ON COLUMN qualifications.normalized_value IS
    'Valeur canonique, comme observables.normalized_value (clé de jointure).';
COMMENT ON COLUMN qualifications.rule_id IS
    'Identifiant de la règle de qualification (ex. R-IOC-01).';
COMMENT ON COLUMN qualifications.rule_version IS
    'Version de la règle ; une nouvelle version crée une nouvelle ligne.';
COMMENT ON COLUMN qualifications.classification IS
    'malicious | suspicious | unknown. unknown = aucun seuil atteint, ou enrichissement indisponible.';
COMMENT ON COLUMN qualifications.reason IS
    'Raison lisible de la classification (ex. malicious threshold reached).';
COMMENT ON COLUMN qualifications.evidence IS
    'Éléments ayant mené à la classification : abuseipdb_score, virustotal_malicious, sources.';
COMMENT ON COLUMN qualifications.qualified_at IS
    'Date de la qualification calculée par le pipeline.';


-- -----------------------------------------------------------------------------
-- 2. Vues pour Grafana (mêmes colonnes qu'en migration 001)
-- -----------------------------------------------------------------------------

-- Une ligne par IP source ; classification = la plus grave des qualifications de l'IP.
CREATE OR REPLACE VIEW grafana_source_ips AS
SELECT g.src_ip,
       g.first_seen,
       g.last_seen,
       g.event_count,
       g.session_count,
       q.classification,
       (a.data ->> 'score')::integer      AS abuseipdb_score,
       (v.data ->> 'malicious')::integer  AS virustotal_detections,
       a.data ->> 'country_code'          AS country_code
  FROM (SELECT host(s.src_ip)             AS src_ip,
               min(s.started_at)          AS first_seen,
               max(s.last_event_at)       AS last_seen,
               sum(s.event_count)::bigint AS event_count,
               count(*)::bigint           AS session_count
          FROM public.sessions s
         GROUP BY s.src_ip) g
  LEFT JOIN LATERAL (
        SELECT classification
          FROM public.qualifications
         WHERE observable_type = 'ip' AND normalized_value = g.src_ip
         ORDER BY CASE classification WHEN 'malicious' THEN 0 WHEN 'suspicious' THEN 1 ELSE 2 END,
                  qualified_at DESC
         LIMIT 1) q ON true
  LEFT JOIN public.enrichments a
    ON a.provider = 'abuseipdb' AND a.type = 'ip' AND a.normalized_value = g.src_ip
   AND a.status = 'enriched'
  LEFT JOIN public.enrichments v
    ON v.provider = 'virustotal' AND v.type = 'ip' AND v.normalized_value = g.src_ip
   AND v.status = 'enriched';

COMMENT ON VIEW grafana_source_ips IS
    'Une ligne par IP source. classification, scores et pays viennent de qualifications et enrichments ; NULL tant que l''IP n''est pas enrichie.';

-- Derniers IoCs : une ligne par observable (qualification la plus récente).
-- ioc_id = observable_id. confidence n'est pas calculée par le pipeline : NULL.
CREATE OR REPLACE VIEW grafana_iocs AS
SELECT o.observable_id    AS ioc_id,
       q.observable_type,
       q.normalized_value AS observable_value,
       q.classification,
       NULL::integer      AS confidence,
       q.rule_id,
       q.rule_version,
       o.first_seen,
       o.last_seen,
       q.qualified_at
  FROM (SELECT DISTINCT ON (observable_type, normalized_value) *
          FROM public.qualifications
         WHERE classification IN ('malicious', 'suspicious')
         ORDER BY observable_type, normalized_value, qualified_at DESC) q
  JOIN public.observables o
    ON o.type = q.observable_type AND o.normalized_value = q.normalized_value;

COMMENT ON VIEW grafana_iocs IS
    'Observables qualifiés malicious ou suspicious (qualification la plus récente). confidence reste NULL.';


-- -----------------------------------------------------------------------------
-- 3. Droits sur les objets
-- -----------------------------------------------------------------------------

GRANT SELECT, INSERT, UPDATE ON qualifications TO miel_app;
-- Les droits SELECT des vues (miel_grafana, miel_app) sont conservés par CREATE OR REPLACE.


-- -----------------------------------------------------------------------------
-- 4. Enregistrement de la migration
-- -----------------------------------------------------------------------------

INSERT INTO schema_migrations (version, description)
VALUES ('003', 'Qualifications : table qualifications, vues grafana_iocs et grafana_source_ips remplies');

COMMIT;
