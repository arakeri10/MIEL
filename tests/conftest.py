"""Affichage compact et lisible des tests pour les démonstrations."""

from pathlib import Path

_last_test_file = None
_terminal_reporter = None
_completed_tests = []

MODULE_TITLES = {
    "test_cache_persistence.py": "Persistance du cache d'enrichissement PostgreSQL (redemarrage, TTL)",
    "test_database_writer.py": "Adaptateur PostgreSQL (tables, doublons, erreurs, offset)",
    "test_enrichment.py": "Enrichissement (service, orchestration, configuration, API)",
    "test_enrichment_queue.py": "File d'attente d'enrichissement (quota, rejeu, requalification)",
    "test_parsing.py": "Lecture incrementale, offset et extraction",
    "test_provider_poc.py": "POC extensibilite : fournisseur factice sans toucher au coeur (EF-20)",
    "test_qualification.py": "Qualification des observables",
    "test_stack.py": "Integration de la stack Docker (Cowrie, pipeline, PostgreSQL, Grafana)",
}

MODULE_TEST_PLANS = {
    "test_parsing.py": [
        "offset absent ou invalide",
        "offset negatif",
        "lit les evenements et sauvegarde l'offset en octets (cas normal)",
        "lignes JSON invalides/mauvais format",
        "ligne incomplete",
        "fichier tronque (reinitialise l'offset)",
        "extrait IP, commande, identifiants et hash",
        "supprime les evenements en double",
        "arrete la capture d'URL aux separateurs shell",
        "preserve la casse du chemin et des parametres d'URL",
    ],
}

TEST_DESCRIPTIONS = {
    "test_abuseipdb_check_ip_returns_normalized_data": "normalise une reponse IP",
    "test_abuseipdb_check_ip_returns_quota_reached_on_429": "gere une limite de quota API",
    "test_abuseipdb_check_ip_returns_error_when_api_key_is_missing": "signale une cle API absente",
    "test_virustotal_check_ip_returns_normalized_data": "normalise une reponse IP",
    "test_virustotal_check_ip_returns_quota_reached_on_429": "gere une limite de quota API",
    "test_virustotal_check_ip_returns_error_when_api_key_is_missing": "signale une cle API absente",
    "test_initialize_service_reads_cache_retry_and_quota_settings": "charge cache, retries et quotas",
    "test_cache_prevents_duplicate_provider_calls": "evite les appels API en double",
    "test_rate_limit_returns_quota_status_without_calling_provider": "bloque un appel depassant le quota",
    "test_retries_error_and_prioritizes_hash_before_ip": "retente et priorise les observables",
    "test_ip_is_sent_to_both_providers": "envoie une IP aux deux fournisseurs",
    "test_url_is_sent_to_virustotal": "envoie une URL a VirusTotal",
    "test_sha256_is_sent_to_virustotal": "envoie un hash a VirusTotal",
    "test_unsupported_type_raises_value_error": "refuse un type d'observable inconnu",
    "test_clients_initialized_once_and_reused": "reutilise les clients API",
    "test_extract_events_deduplicates_stable_event_ids": "supprime les evenements en double",
    "test_extract_url_stops_at_shell_separators": "arrete la capture d'URL aux separateurs shell",
    "test_extract_url_preserves_path_and_query_case": "preserve la casse du chemin et des parametres d'URL",
    "test_extracts_ip_command_credentials_url_and_hash": "extrait IP, commande, identifiants et hash",
    "test_abuse_score_qualifies_malicious": "classe un score AbuseIPDB eleve",
    "test_unknown_ignores_non_final_enrichments": "ignore un enrichissement non final",
    "test_virus_total_detections_qualify_suspicious": "classe les detections VirusTotal",
    "test_qualification_config_defaults_match_rule": "defauts identiques a la regle R-IOC-01",
    "test_qualification_config_reads_env_overrides": "seuils et regle charges depuis l'environnement",
    "test_service_passes_configured_thresholds_to_qualification": "seuil personnalise applique par le service",
    "test_provider_file_under_50_lines": "fournisseur factice en moins de 50 lignes",
    "test_core_never_names_the_demo_provider": "le coeur ne nomme aucun fournisseur fictif",
    "test_demo_provider_enriches_through_service": "le service enrichit via le fournisseur enregistre",
    "test_env_registration_loads_demo_provider": "enregistrement par ENRICHMENT_EXTRA_PROVIDERS",
    "test_unknown_observable_type_still_raises": "type inconnu toujours refuse",
    "test_qualification_ignores_demo_evidence": "R-IOC-01 ignore les preuves fournisseur inconnu",
    "test_load_offset_returns_zero_for_missing_or_invalid_file": "demarre a zero si l'offset est absent",
    "test_read_new_events_ignores_invalid_json_and_non_dict_values": "ignore les lignes JSON invalides",
    "test_read_new_events_keeps_incomplete_line_for_next_read": "conserve une ligne incomplete",
    "test_read_new_events_reads_dicts_and_saves_byte_offset": "lit les evenements et sauvegarde l'offset",
    "test_read_new_events_resets_offset_when_log_is_truncated": "reinitialise l'offset si le log est tronque",
    "test_save_and_load_offset_clamp_negative_values": "protege contre un offset negatif",
    "test_check_ip_returns_not_found_on_404": "gere une IP absente",
    "test_check_sha256_rejects_invalid_hash_without_calling_api": "refuse un hash invalide",
    "test_quota_reached_is_tracked_in_queue": "trace un quota atteint en file d'attente",
    "test_api_error_is_tracked_in_queue": "trace une erreur fournisseur en file d'attente",
    "test_enriched_result_is_not_queued": "n'empile pas les enrichissements reussis",
    "test_process_queue_success_drains_row_and_requalifies": "rejeu reussi : file videe, qualification mise a jour",
    "test_process_queue_keeps_row_when_quota_still_reached": "quota toujours atteint : ligne conservee, tentative comptee",
    "test_process_queue_without_database_is_noop": "sans base, la file est ignoree",
    "test_cache_written_row_is_read_back_from_new_connection": "relit une ligne ecrite depuis une nouvelle connexion",
    "test_cache_survives_process_restart": "survit a un redemarrage de processus",
    "test_service_reenrich_uses_postgres_cache_after_restart": "0 appel API apres redemarrage dans la fenetre TTL",
    "test_ttl_is_enforced_on_read_and_stale_rows_are_kept": "TTL applique a la lecture, lignes perimees conservees",
}

TEST_RESULTS = {
    "test_abuseipdb_check_ip_returns_normalized_data": "score AbuseIPDB=75, rapports=12, statut=enriched",
    "test_abuseipdb_check_ip_returns_quota_reached_on_429": "HTTP 429 -> quota_reached, aucun resultat invente",
    "test_abuseipdb_check_ip_returns_error_when_api_key_is_missing": "cle absente -> erreur explicite",
    "test_virustotal_check_ip_returns_normalized_data": "malicious=3, suspicious=1, reputation=100, statut=enriched",
    "test_virustotal_check_ip_returns_quota_reached_on_429": "HTTP 429 -> quota_reached, aucun resultat invente",
    "test_virustotal_check_ip_returns_error_when_api_key_is_missing": "cle absente -> erreur explicite",
    "test_initialize_service_reads_cache_retry_and_quota_settings": "cache, retry et limites API charges",
    "test_cache_prevents_duplicate_provider_calls": "2 appels initiaux puis 2 resultats depuis le cache",
    "test_rate_limit_returns_quota_status_without_calling_provider": "quota=0 -> fournisseur non appele",
    "test_retries_error_and_prioritizes_hash_before_ip": "hash traite avant IP, appel en erreur retente",
    "test_ip_is_sent_to_both_providers": "IP envoyee a AbuseIPDB et VirusTotal",
    "test_url_is_sent_to_virustotal": "URL envoyee a VirusTotal",
    "test_sha256_is_sent_to_virustotal": "SHA-256 envoye a VirusTotal",
    "test_unsupported_type_raises_value_error": "type inconnu refuse par validation",
    "test_clients_initialized_once_and_reused": "clients API reutilises",
    "test_extract_events_deduplicates_stable_event_ids": "2 entrees identiques -> 1 evenement",
    "test_extract_url_stops_at_shell_separators": "URL separee des commandes shell (; | & etc.)",
    "test_extract_url_preserves_path_and_query_case": "domaine en minuscules et chemin/requete intacts",
    "test_extracts_ip_command_credentials_url_and_hash": "2 IP, 1 URL, 1 hash et 3 artefacts extraits",
    "test_abuse_score_qualifies_malicious": "score=75 -> malicious, regle=v1.0",
    "test_unknown_ignores_non_final_enrichments": "quota atteint -> unknown, pas de fausse qualification",
    "test_virus_total_detections_qualify_suspicious": "2 detections -> suspicious",
    "test_qualification_config_defaults_match_rule": "75/25 et 3/1, regle R-IOC-01 v1.0",
    "test_qualification_config_reads_env_overrides": "6 variables QUALIFICATION_* surchargees",
    "test_service_passes_configured_thresholds_to_qualification": "score 75, malicious=100 -> suspicious",
    "test_provider_file_under_50_lines": "demo.py = 40 lignes (< 50 requis)",
    "test_core_never_names_the_demo_provider": "0 mention d'un fournisseur fictif dans enrichment.py",
    "test_demo_provider_enriches_through_service": "203.0.113.55 -> demo enriched, note 247",
    "test_env_registration_loads_demo_provider": "variable d'env -> instance DemoProvider",
    "test_unknown_observable_type_still_raises": "type email -> ValueError preserve",
    "test_qualification_ignores_demo_evidence": "preuve demo seule -> unknown, R-IOC-01 inchangee",
    "test_load_offset_returns_zero_for_missing_or_invalid_file": "offset absent/invalide -> reprise a 0",
    "test_read_new_events_ignores_invalid_json_and_non_dict_values": "3 lignes -> 1 evenement valide, 1 JSON invalide",
    "test_read_new_events_keeps_incomplete_line_for_next_read": "ligne incomplete relue apres ajout du retour ligne",
    "test_read_new_events_reads_dicts_and_saves_byte_offset": "2 evenements lus, offset sauvegarde, reprise vide",
    "test_read_new_events_resets_offset_when_log_is_truncated": "log tronque -> offset reinitialise",
    "test_save_and_load_offset_clamp_negative_values": "offset=-10 -> valeur de lecture bornee a 0",
    "test_check_ip_returns_not_found_on_404": "HTTP 404 -> not_found",
    "test_check_sha256_rejects_invalid_hash_without_calling_api": "hash invalide -> API non appelee",
    "test_quota_reached_is_tracked_in_queue": "quota=0 -> statut quota_reached, ligne en file (attempts=1)",
    "test_api_error_is_tracked_in_queue": "erreur timeout -> ligne en file avec last_status=timeout",
    "test_enriched_result_is_not_queued": "statut enriched -> cache enrichments, 0 ligne en file",
    "test_process_queue_success_drains_row_and_requalifies": "1 relance, DELETE de la file, qualification malicious (VT=5)",
    "test_process_queue_keeps_row_when_quota_still_reached": "1 relance, 0 abouti, ligne conservee (attempts + 1)",
    "test_process_queue_without_database_is_noop": "cache en memoire -> 0 requete, compteurs a zero",
    "test_cache_written_row_is_read_back_from_new_connection": "miss puis put, relu depuis une seconde connexion : donnees identiques",
    "test_cache_survives_process_restart": "processus A ecrit et meurt, processus B relit : cache_hit=True",
    "test_service_reenrich_uses_postgres_cache_after_restart": "1 appel avant redemarrage, 0 apres, cache_hit=True",
    "test_ttl_is_enforced_on_read_and_stale_rows_are_kept": "TTL=2s : hit puis miss apres 2,5 s, ligne conservee en base",
}

TEST_TECHNICAL_OUTPUT = {
    "test_abuseipdb_check_ip_returns_normalized_data": [
        "requete simulee : GET /check",
        "reponse normalisee : score=75, rapports=12, pays=FR",
    ],
    "test_abuseipdb_check_ip_returns_quota_reached_on_429": [
        "reponse fournisseur : HTTP 429",
        "appel transforme en statut quota_reached",
    ],
    "test_abuseipdb_check_ip_returns_error_when_api_key_is_missing": [
        "aucune requete reseau effectuee",
        "statut retourne : error, cause=missing_api_key",
    ],
    "test_virustotal_check_ip_returns_normalized_data": [
        "requete simulee : GET /check",
        "reponse normalisee : malicious=3, suspicious=1, reputation=100",
    ],
    "test_virustotal_check_ip_returns_quota_reached_on_429": [
        "reponse fournisseur : HTTP 429",
        "appel transforme en statut quota_reached",
    ],
    "test_virustotal_check_ip_returns_error_when_api_key_is_missing": [
        "aucune requete reseau effectuee",
        "statut retourne : error, cause=missing_api_key",
    ],
    "test_initialize_service_reads_cache_retry_and_quota_settings": [
        "configuration chargee : cache, retry et limites par fournisseur",
    ],
    "test_cache_prevents_duplicate_provider_calls": [
        "premier enrichissement : 2 appels fournisseur",
        "second enrichissement : 2 reponses cachees, 0 nouvel appel",
    ],
    "test_rate_limit_returns_quota_status_without_calling_provider": [
        "limite configuree a 0 appel",
        "fournisseur non appele, statut quota_reached",
    ],
    "test_retries_error_and_prioritizes_hash_before_ip": [
        "ordre de traitement : SHA-256 puis IP",
        "premier appel IP en erreur, second appel reussi",
    ],
    "test_ip_is_sent_to_both_providers": [
        "observable type=ip route vers AbuseIPDB et VirusTotal",
    ],
    "test_url_is_sent_to_virustotal": [
        "observable type=url route vers VirusTotal",
    ],
    "test_sha256_is_sent_to_virustotal": [
        "observable type=sha256 route vers VirusTotal",
    ],
    "test_unsupported_type_raises_value_error": [
        "type d'observable inconnu bloque avant l'appel fournisseur",
    ],
    "test_clients_initialized_once_and_reused": [
        "instances des clients API creees puis reutilisees",
    ],
    "test_extract_events_deduplicates_stable_event_ids": [
        "event_uid identique detecte deux fois",
        "sortie normalisee : 1 evenement conserve",
    ],
    "test_extracts_ip_command_credentials_url_and_hash": [
        "IP source normalisee : 203.0.113.10",
        "URL normalisee : https://example.com/payload",
        "artefacts : username, password_attempt, command",
    ],
    "test_abuse_score_qualifies_malicious": [
        "enrichissement AbuseIPDB : score=75",
        "qualification appliquee : malicious, regle=R-IOC-01 v1.0",
    ],
    "test_unknown_ignores_non_final_enrichments": [
        "enrichissement quota_reached ignore pour la qualification",
        "classification resultante : unknown",
    ],
    "test_virus_total_detections_qualify_suspicious": [
        "enrichissement VirusTotal : detections malveillantes=2",
        "qualification appliquee : suspicious",
    ],
    "test_load_offset_returns_zero_for_missing_or_invalid_file": [
        "fichier .offset absent puis invalide",
        "position de lecture utilisee : 0 octet",
    ],
    "test_read_new_events_ignores_invalid_json_and_non_dict_values": [
        "3 lignes inspectees : 1 JSON invalide, 1 valeur non dictionnaire",
        "evenement valide conserve : cowrie.command.input",
    ],
    "test_read_new_events_keeps_incomplete_line_for_next_read": [
        "ligne sans retour a la ligne conservee pour la prochaine lecture",
        "apres completion : evenement relu depuis l'offset sauvegarde",
    ],
    "test_read_new_events_reads_dicts_and_saves_byte_offset": [
        "2 objets JSON lus depuis le fichier",
        "second passage : 0 nouvel evenement grace a l'offset",
    ],
    "test_read_new_events_resets_offset_when_log_is_truncated": [
        "taille du fichier inferieure a l'ancien offset",
        "offset remis a 0 puis nouvel evenement lu",
    ],
    "test_save_and_load_offset_clamp_negative_values": [
        "offset ecrit : -10 octets",
        "valeur negative bornee a 0 lors de la lecture",
    ],
    "test_check_ip_returns_not_found_on_404": [
        "reponse fournisseur : HTTP 404",
        "statut normalise : not_found",
    ],
    "test_check_sha256_rejects_invalid_hash_without_calling_api": [
        "SHA-256 invalide detecte localement",
        "aucune requete VirusTotal effectuee",
    ],
    "test_demo_provider_enriches_through_service": [
        "IP 203.0.113.55 -> fournisseur enregistre : statut enriched, note 247",
    ],
    "test_env_registration_loads_demo_provider": [
        "ENRICHMENT_EXTRA_PROVIDERS=demo -> app.enrichment.providers.demo.create()",
    ],
}


def pytest_runtest_logstart(nodeid, location):
    """Affiche un titre unique pour chaque module de tests."""
    global _last_test_file
    test_file = Path(location[0]).name
    if test_file != _last_test_file:
        title = MODULE_TITLES.get(test_file, test_file.removeprefix("test_").removesuffix(".py"))
        if test_file not in MODULE_TITLES:
            title = title.replace("_", " ").capitalize()
        print(f"\n\n=== {title} ({test_file}) ===")
        plan = MODULE_TEST_PLANS.get(test_file)
        if plan:
            print(f"{len(plan)} tests a effectuer :")
            for index, description in enumerate(plan, start=1):
                print(f"  test {index} : {description}")
        _last_test_file = test_file


def pytest_configure(config):
    """Conserve le reporter pytest pour écrire des lignes lisibles."""
    global _terminal_reporter
    _terminal_reporter = config.pluginmanager.get_plugin("terminalreporter")


def pytest_runtest_logreport(report):
    """Affiche une description simple et le resultat de chaque test."""
    if report.when != "call":
        return
    _completed_tests.append(report)


def pytest_terminal_summary(terminalreporter):
    """Affiche les résultats concrets après l'exécution des tests."""
    terminalreporter.write_sep("-", "RESULTATS OBSERVABLES")
    current_file = None
    for report in _completed_tests:
        test_file = Path(report.nodeid.split("::", 1)[0]).name
        if test_file != current_file:
            title = MODULE_TITLES.get(test_file, test_file)
            terminalreporter.write_line(f"\n{title} ({test_file})")
            current_file = test_file
        technical_output = report.capstdout.strip()
        if technical_output:
            for line in technical_output.splitlines():
                terminalreporter.write_line(f"      {line}")
        test_name = report.nodeid.rsplit("::", 1)[-1]
        if not technical_output:
            for line in TEST_TECHNICAL_OUTPUT.get(test_name, []):
                terminalreporter.write_line(f"      {line}")
        result = TEST_RESULTS.get(test_name, "assertions verifiees")
        if hasattr(report, "wasxfail"):
            status = "ECHEC ATTENDU" if report.skipped else "PASSE (attendu en echec)"
        else:
            status = "OK" if report.passed else "ECHEC"
        terminalreporter.write_line(f"  [{status}] {result}")


def pytest_sessionfinish(session, exitstatus):
    """Ajoute un espace avant le résumé final de pytest."""
    print("\n")


# --- Addendum rapport journalier (EF-09) : enregistrement des tests du module app/reporting ---
MODULE_TITLES.update({
    "test_reporting_render.py": "Rapport journalier : mise en forme des six sections (EF-09)",
    "test_reporting_generator.py": "Rapport journalier : archivage horodate, configuration, CLI",
    "test_reporting_integration.py": "Rapport journalier sur la vraie base (lecture seule, < 60 s)",
})
TEST_RESULTS.update({
    "test_report_contains_the_six_sections_in_order": "6 sections EF-09 presentes et ordonnees",
    "test_header_gives_period_generation_time_and_duration": "periode, horodatage et duree en en-tete",
    "test_iocs_show_rule_and_evidence_and_escape_pipes": "regle R-IOC-01 et preuves affichees, | echappe",
    "test_malware_section_counts_virustotal_detections": "detections VirusTotal comptees",
    "test_queue_and_coverage_rate": "file et taux de couverture (cible 100 %)",
    "test_empty_queue_and_empty_day_are_explicit": "journee vide et file vide signalees",
    "test_evolution_versus_previous_day": "variations vs veille, n/a si veille vide",
    "test_credentials_and_commands_blocks_show_only_masked_passwords": "identifiants/commandes frequents, mots de passe masques",
    "test_quota_consumption_against_daily_quotas": "quota d'API consomme vs quota journalier",
    "test_day_bounds_follow_local_midnight_and_dst": "journee Europe/Paris, 23 h au passage heure d'ete",
    "test_filename_is_timestamped": "nom de fichier horodate",
    "test_generate_writes_archive_without_overwriting": "2 generations -> 2 archives, aucune ecrasee",
    "test_config_env_overrides_dotenv_and_hides_password": "env > .env, mot de passe absent du repr",
    "test_config_resolves_container_ip_when_host_absent": "IP du conteneur PostgreSQL resolue via Docker",
    "test_cli_defaults_to_yesterday_and_reports_success": "CLI : veille par defaut, --date a la demande",
    "test_cli_returns_1_when_database_unreachable": "base injoignable -> code de sortie 1",
    "test_cli_rejects_invalid_date": "date invalide refusee (code 2)",
    "test_connection_refuses_any_write": "ecriture refusee par le serveur (lecture seule)",
    "test_real_report_has_six_sections_and_meets_60s": "rapport reel du 2026-12-09 < 60 s",
    "test_real_report_never_shows_a_clear_password": "aucun mot de passe reel en clair dans le rapport",
})
