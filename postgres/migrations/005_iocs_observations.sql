-- =============================================================================
-- MIEL — Migration 005 : la vue grafana_iocs expose le nombre d'observations
-- =============================================================================
--
-- Contenu :
--   * vue : grafana_iocs gagne la colonne `occurrences` (nombre de fois où
--     l'observable a été vu dans les événements) en FIN de liste de colonnes —
--     seul ajout possible avec CREATE OR REPLACE VIEW.
--   * raison : le panneau Grafana « IoC qualifiés » affiche désormais
--     `occurrences` à la place de `rule_version` (toujours « 1.0 » : peu
--     lisible). rule_version reste en base (clé de la table) pour l'audit et
--     le module reporting, qui l'affichent toujours.
--   * droits : inchangés — CREATE OR REPLACE conserve les GRANT existants
--     (miel_grafana, miel_app).
--
-- Consumers : grafana/dashboards/miel-vue-ensemble.json (panneau « IoC qualifiés »)
--             et grafana/QUERIES.md (§ 6).
-- Cible   : PostgreSQL 15 ou plus récent.
-- Lancer  : psql -v ON_ERROR_STOP=1 -U <admin> -d miel -f 005_iocs_observations.sql
--           (ou : docker compose exec postgres bash /docker-entrypoint-initdb.d/init-roles.sh)
-- =============================================================================

BEGIN;

SET LOCAL search_path = public;

-- Garde-fou : refuser une seconde application de la migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '005') THEN
        RAISE EXCEPTION 'La migration 005 est déjà appliquée sur cette base.';
    END IF;
END
$$;


-- -----------------------------------------------------------------------------
-- 1. grafana_iocs : ajout de occurrences en fin de vue
-- -----------------------------------------------------------------------------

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
       q.qualified_at,
       o.occurrences
  FROM (SELECT DISTINCT ON (observable_type, normalized_value) *
          FROM public.qualifications
         WHERE classification IN ('malicious', 'suspicious')
         ORDER BY observable_type, normalized_value, qualified_at DESC) q
  JOIN public.observables o
    ON o.type = q.observable_type AND o.normalized_value = q.normalized_value;

COMMENT ON VIEW grafana_iocs IS
    'Observables qualifiés malicious ou suspicious (qualification la plus récente). confidence reste NULL. occurrences (005) = nombre de fois où l''observable a été vu.';


-- -----------------------------------------------------------------------------
-- 2. Enregistrement de la migration
-- -----------------------------------------------------------------------------

INSERT INTO schema_migrations (version, description)
VALUES ('005', 'Vue grafana_iocs : colonne occurrences en fin (le panneau IoC l''affiche à la place de rule_version)');

COMMIT;
