-- =============================================================================
-- MIEL — Migration 004 : file d'attente des enrichissements CTI (ENF-11)
-- =============================================================================
--
-- Contenu :
--   * table  : enrichment_queue — observables dont l'enrichissement CTI n'a pas
--              abouti (quota API atteint, erreur fournisseur). Le pipeline les
--              rejoue périodiquement (ENRICHMENT_QUEUE_INTERVAL_SECONDS) ; une
--              ligne est supprimée dès que l'enrichissement aboutit et
--              l'observable est re-qualifié.
--   * traçabilité : queued_at (premier passage en file), last_attempt_at,
--              attempts, last_status — preuve que les observables finissent par
--              être enrichis même sous quota (CdC §8 : 100 % en 24 h).
--   * droits : miel_app a aussi le droit DELETE — contrairement aux autres
--              tables, vider la file fait partie du traitement (ENF-11).
--
-- Écrit par : app/enrichment/enrichment.py (EnrichmentService._enqueue_pending
--             et EnrichmentService.process_queue).
-- Jointure avec observables : (type, normalized_value), comme enrichments (002).
--
-- Cible   : PostgreSQL 15 ou plus récent.
-- Lancer  : psql -v ON_ERROR_STOP=1 -U <admin> -d miel -f 004_enrichment_queue.sql
-- =============================================================================

BEGIN;

SET LOCAL search_path = public;

-- Garde-fou : refuser une seconde application de la migration.
DO $$
BEGIN
    IF EXISTS (SELECT  1 FROM public.schema_migrations WHERE version = '004') THEN
        RAISE EXCEPTION 'La migration 004 est déjà appliquée sur cette base.';
    END IF;
END
$$;


-- -----------------------------------------------------------------------------
-- 1. File d'attente des enrichissements
-- -----------------------------------------------------------------------------

CREATE TABLE enrichment_queue (
    provider          text        NOT NULL,
    type              text        NOT NULL,
    normalized_value  text        NOT NULL,
    queued_at         timestamptz NOT NULL DEFAULT now(),
    last_attempt_at   timestamptz,
    attempts          integer     NOT NULL DEFAULT 0,
    last_status       text,

    CONSTRAINT enrichment_queue_pkey         PRIMARY KEY (provider, type, normalized_value),
    CONSTRAINT enrichment_queue_provider_chk CHECK (provider IN ('abuseipdb', 'virustotal')),
    CONSTRAINT enrichment_queue_type_chk     CHECK (type IN ('ip', 'url', 'sha256')),
    CONSTRAINT enrichment_queue_value_chk    CHECK (normalized_value <> ''),
    CONSTRAINT enrichment_queue_attempts_chk CHECK (attempts >= 0)
);

COMMENT ON TABLE enrichment_queue IS
    'Enrichissements CTI en attente : quota atteint ou erreur fournisseur. Rejoués par le pipeline ; la ligne est supprimée dès que l''enrichissement aboutit (ENF-11).';
COMMENT ON COLUMN enrichment_queue.provider IS
    'abuseipdb | virustotal.';
COMMENT ON COLUMN enrichment_queue.type IS
    'ip | url | sha256, comme observables.type.';
COMMENT ON COLUMN enrichment_queue.normalized_value IS
    'Valeur canonique, comme observables.normalized_value (clé de jointure).';
COMMENT ON COLUMN enrichment_queue.queued_at IS
    'Premier passage en file : mesure le délai d''enrichissement (ENF-11).';
COMMENT ON COLUMN enrichment_queue.last_attempt_at IS
    'Dernière relance de l''enrichissement.';
COMMENT ON COLUMN enrichment_queue.attempts IS
    'Nombre de relances depuis le premier passage en file.';
COMMENT ON COLUMN enrichment_queue.last_status IS
    'Dernier motif d''échec : rate_limit, quota_reached (HTTP 429) ou erreur fournisseur (timeout, ...).';


-- -----------------------------------------------------------------------------
-- 2. Droits sur les objets
-- -----------------------------------------------------------------------------

GRANT SELECT, INSERT, UPDATE, DELETE ON enrichment_queue TO miel_app;


-- -----------------------------------------------------------------------------
-- 3. Enregistrement de la migration
-- -----------------------------------------------------------------------------

INSERT INTO schema_migrations (version, description)
VALUES ('004', 'File d''attente des enrichissements CTI : table enrichment_queue (rejeu des quota/erreurs, ENF-11)');

COMMIT;
