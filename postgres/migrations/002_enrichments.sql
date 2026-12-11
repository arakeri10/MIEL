-- =============================================================================
-- MIEL — Migration 002 : enrichissements CTI (AbuseIPDB, VirusTotal)
-- =============================================================================
--
-- Contenu :
--   * table  : enrichments — dernier résultat de chaque fournisseur pour chaque
--              observable (type, valeur normalisée). Sert aussi de cache au
--              pipeline : une ligne plus récente que ENRICHMENT_CACHE_TTL_SECONDS
--              évite un nouvel appel API. Les lignes plus anciennes sont gardées
--              et rafraîchies (INSERT ... ON CONFLICT DO UPDATE), jamais supprimées.
--   * droits : miel_app lit et écrit (pas de DELETE, comme les autres tables).
--
-- Écrit par : app/enrichment/enrichment.py (PostgresEnrichmentCache).
-- Seuls les statuts enriched et not_found sont stockés (ni error, ni quota_reached).
-- Jointure avec observables : (type, normalized_value).
-- La qualification, les IoCs et les vues Grafana arrivent en migration 003.
--
-- Cible   : PostgreSQL 15 ou plus récent.
-- Lancer  : psql -v ON_ERROR_STOP=1 -U <admin> -d miel -f 002_enrichments.sql
-- Le script s'exécute dans une seule transaction : en cas d'erreur, rien n'est appliqué.
-- =============================================================================

BEGIN;

SET LOCAL search_path = public;

-- Garde-fou : refuser une seconde application de la migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '002') THEN
        RAISE EXCEPTION 'La migration 002 est déjà appliquée sur cette base.';
    END IF;
END
$$;


-- -----------------------------------------------------------------------------
-- 1. Enrichissements
-- -----------------------------------------------------------------------------

CREATE TABLE enrichments (
    provider          text        NOT NULL,
    type              text        NOT NULL,
    normalized_value  text        NOT NULL,
    status            text        NOT NULL,
    data              jsonb       NOT NULL DEFAULT '{}'::jsonb,
    requested_at      timestamptz NOT NULL,
    fetched_at        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT enrichments_pkey          PRIMARY KEY (provider, type, normalized_value),
    CONSTRAINT enrichments_provider_chk  CHECK (provider IN ('abuseipdb', 'virustotal')),
    CONSTRAINT enrichments_type_chk      CHECK (type IN ('ip', 'url', 'sha256')),
    CONSTRAINT enrichments_value_chk     CHECK (normalized_value <> ''),
    CONSTRAINT enrichments_status_chk    CHECK (status IN ('enriched', 'not_found')),
    CONSTRAINT enrichments_data_chk      CHECK (jsonb_typeof(data) = 'object')
);

COMMENT ON TABLE enrichments IS
    'Dernier résultat CTI par (fournisseur, type, valeur normalisée). Sert de cache au pipeline (TTL appliqué à la lecture).';
COMMENT ON COLUMN enrichments.provider IS
    'abuseipdb | virustotal.';
COMMENT ON COLUMN enrichments.type IS
    'ip | url | sha256, comme observables.type.';
COMMENT ON COLUMN enrichments.normalized_value IS
    'Valeur canonique, comme observables.normalized_value (clé de jointure).';
COMMENT ON COLUMN enrichments.status IS
    'enriched (données reçues) | not_found (inconnu du fournisseur). Les erreurs ne sont pas stockées.';
COMMENT ON COLUMN enrichments.data IS
    'Données normalisées : AbuseIPDB score, total_reports, country_code... ; VirusTotal malicious, suspicious, harmless, reputation...';
COMMENT ON COLUMN enrichments.requested_at IS
    'Début de l''appel API.';
COMMENT ON COLUMN enrichments.fetched_at IS
    'Réception du résultat. Comparée à ENRICHMENT_CACHE_TTL_SECONDS pour décider d''un nouvel appel.';


-- -----------------------------------------------------------------------------
-- 2. Droits sur les objets
-- -----------------------------------------------------------------------------

GRANT SELECT, INSERT, UPDATE ON enrichments TO miel_app;


-- -----------------------------------------------------------------------------
-- 3. Enregistrement de la migration
-- -----------------------------------------------------------------------------

INSERT INTO schema_migrations (version, description)
VALUES ('002', 'Enrichissements CTI : table enrichments (résultats AbuseIPDB / VirusTotal, cache du pipeline)');

COMMIT;
