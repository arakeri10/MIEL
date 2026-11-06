-- Vue de réputation des IP : une ligne par IP observée, avec son score AbuseIPDB.
-- Elle donne à Grafana le score et le pays sans lui ouvrir les tables brutes.
-- À transmettre au responsable BDD avec la liste des index souhaités.
CREATE VIEW v_ip_reputation AS
SELECT o.value        AS ip,
       e.score        AS score,
       e.country_code AS country_code,
       e.isp          AS isp,
       e.status       AS status,       -- enriched | unknown | pending | quota | error
       e.enriched_at  AS enriched_at,
       o.count        AS observed_count,
       o.first_seen,
       o.last_seen
FROM observables o
LEFT JOIN enrichments e ON e.observable_id = o.id AND e.source = 'abuseipdb'
WHERE o.type = 'ip';

GRANT SELECT ON v_ip_reputation TO grafana_ro;
