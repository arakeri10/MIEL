-- =============================================================================
-- MIEL — Migration 006 : mots de passe à moitié masqués pour Grafana
-- =============================================================================
--
-- Contenu :
--   * fonction : mask_secret_half(text) — garde la première moitié (arrondie à
--     l'inférieur) des caractères et masque le reste (au plus 10 « * ») :
--     « Password » → « Pass**** », « 123456 » → « 123*** », « root » → « ro** »,
--     un seul caractère → « * ». mask_secret (001) reste inchangée pour les
--     autres usages (grafana_login_attempts, rapports).
--   * vue : grafana_password_attempts, une tentative par ligne avec
--     password_key, clé opaque (plus petit artifact_id de la même valeur) qui
--     permet de regrouper sur la vraie valeur sans l'exposer : deux mots de
--     passe différents de même masque restent séparés.
--   * droits : SELECT pour miel_grafana et miel_app, comme les autres vues.
--
-- Consumers : grafana/dashboards/miel-vue-ensemble.json (panneau « Top 10 mots
--             de passe tentés »).
-- Cible   : PostgreSQL 15 ou plus récent.
-- Lancer  : psql -v ON_ERROR_STOP=1 -U <admin> -d miel -f 006_password_half_mask.sql
--           (ou : docker compose exec postgres bash /docker-entrypoint-initdb.d/init-roles.sh)
-- =============================================================================

BEGIN;

SET LOCAL search_path = public;

-- Garde-fou : refuser une seconde application de la migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '006') THEN
        RAISE EXCEPTION 'La migration 006 est déjà appliquée sur cette base.';
    END IF;
END
$$;


-- -----------------------------------------------------------------------------
-- 1. Fonction de masquage partiel
-- -----------------------------------------------------------------------------

CREATE FUNCTION mask_secret_half(p_secret text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN p_secret IS NULL THEN NULL
        ELSE left(p_secret, length(p_secret) / 2)
             || repeat('*', least(length(p_secret) - length(p_secret) / 2, 10))
    END
$$;

COMMENT ON FUNCTION mask_secret_half(text) IS
    'Masque un secret pour l''affichage : première moitié visible (arrondie à l''inférieur), le reste en * (10 au plus).';


-- -----------------------------------------------------------------------------
-- 2. Vue grafana_password_attempts
-- -----------------------------------------------------------------------------

CREATE VIEW grafana_password_attempts AS
SELECT e.occurred_at                                   AS time,
       min(p.artifact_id) OVER (PARTITION BY p.value) AS password_key,
       mask_secret_half(p.value)                      AS password_masked
  FROM public.events e
  JOIN public.behavioral_artifacts p
    ON p.event_id = e.event_id AND p.type = 'password_attempt'
 WHERE e.event_type IN ('login_failed', 'login_success');

COMMENT ON VIEW grafana_password_attempts IS
    'Une tentative de mot de passe par ligne, à moitié masqué (EF-08). password_key : clé opaque de la valeur réelle, pour regrouper sans la révéler.';


-- -----------------------------------------------------------------------------
-- 3. Droits
-- -----------------------------------------------------------------------------

GRANT SELECT ON grafana_password_attempts TO miel_grafana, miel_app;


-- -----------------------------------------------------------------------------
-- 4. Enregistrement de la migration
-- -----------------------------------------------------------------------------

INSERT INTO schema_migrations (version, description)
VALUES ('006', 'Fonction mask_secret_half et vue grafana_password_attempts (top mots de passe à moitié masqués)');

COMMIT;
