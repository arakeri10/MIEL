"""EF-20 — POC d'extensibilité : un fournisseur factice sans toucher au cœur.

Critère #204 : « ajout d'un provider factice en < 50 lignes sans toucher au
reste (test d'architecture) ». Le cœur dispatche via le registre
`EnrichmentService.clients` et le contrat `check_<type>` (docs/enrichment-api.md) ;
ces tests prouvent qu'un fournisseur ajouté dans un seul fichier est servi tel
quel, et que le cœur ne le nomme pas.
"""
import os
import re
import unittest
from pathlib import Path
from unittest.mock import Mock

from app.enrichment.enrichment import EnrichmentService, load_extra_providers
from app.enrichment.providers.demo import DemoProvider
from app.qualification.qualification import qualify_observable

RACINE = Path(__file__).resolve().parents[1]
FICHIER_PROVIDER = RACINE / "app" / "enrichment" / "providers" / "demo.py"
FICHIER_COEUR = RACINE / "app" / "enrichment" / "enrichment.py"

OBSERVABLE = {"id": 1, "type": "ip", "normalized_value": "203.0.113.55"}


class ProviderPocTests(unittest.TestCase):
    def test_provider_file_under_50_lines(self):
        """Le fournisseur factice tient en moins de 50 lignes (critère EF-20)."""
        lignes = FICHIER_PROVIDER.read_text(encoding="utf-8").splitlines()
        self.assertTrue(lignes)
        self.assertLess(len(lignes), 50, f"demo.py fait {len(lignes)} lignes")

    def test_core_never_names_the_demo_provider(self):
        """Le cœur ne cite aucun fournisseur fictif : dispatch par registre."""
        source = FICHIER_COEUR.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\bdemo\b", source, re.IGNORECASE))

    def test_demo_provider_enriches_through_service(self):
        """Le service sert le fournisseur enregistré via le contrat public."""
        service = EnrichmentService(Mock(), Mock(), extra_providers={"demo": DemoProvider()})
        resultats = service.enrich([OBSERVABLE])
        # Les clients Mock renvoient des Mock : seuls les dicts sont des résultats réels.
        factices = [r for r in resultats if isinstance(r, dict) and r.get("provider") == "demo"]
        self.assertEqual(len(factices), 1)
        resultat = factices[0]
        for champ in ("observable_id", "provider", "status", "requested_at",
                      "completed_at", "data", "error", "cache_hit"):
            self.assertIn(champ, resultat)
        self.assertEqual(resultat["status"], "enriched")
        self.assertIsInstance(resultat["data"]["demo_score"], int)

    def test_env_registration_loads_demo_provider(self):
        """ENRICHMENT_EXTRA_PROVIDERS enregistre le fournisseur sans modifier le code."""
        os.environ["ENRICHMENT_EXTRA_PROVIDERS"] = "demo"
        try:
            charges = load_extra_providers()
        finally:
            del os.environ["ENRICHMENT_EXTRA_PROVIDERS"]
        self.assertIn("demo", charges)
        self.assertIsInstance(charges["demo"], DemoProvider)

    def test_unknown_observable_type_still_raises(self):
        """Comportement historique préservé : un type inconnu est refusé."""
        service = EnrichmentService(Mock(), Mock())
        with self.assertRaises(ValueError):
            service._providers("email")

    def test_qualification_ignores_demo_evidence(self):
        """La règle R-IOC-01 ne consomme que les preuves AbuseIPDB/VirusTotal."""
        service = EnrichmentService(Mock(), Mock(), extra_providers={"demo": DemoProvider()})
        resultats = service.enrich([OBSERVABLE])
        qualification = qualify_observable(OBSERVABLE, resultats)
        self.assertEqual(qualification["classification"], "unknown")
        self.assertEqual(qualification["evidence"]["abuseipdb_score"], 0)
