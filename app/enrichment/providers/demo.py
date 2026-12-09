"""Fournisseur CTI factice — POC EF-20 : extensibilité sans toucher au cœur.

S'ajoute tel quel : déclare ses types, implémente le contrat check_<type>
et la fabrique create() (voir docs/enrichment-api.md §1 et §5). Réponse
déterministe, aucun appel réseau.
"""
import hashlib

from app.enrichment.API.results import build_result, utc_now


class DemoProvider:
    """Source fictive : « note de risque » = 1er octet du SHA-256 de la valeur."""

    name = "demo"
    observable_types = ("ip", "url", "sha256")

    def check_ip(self, observable_id: int, ip_address: str) -> dict:
        return self._check(observable_id, ip_address)

    def check_url(self, observable_id: int, url: str) -> dict:
        return self._check(observable_id, url)

    def check_sha256(self, observable_id: int, sha256: str) -> dict:
        return self._check(observable_id, sha256)

    def _check(self, observable_id: int, value: str) -> dict:
        note = int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:2], 16)
        return build_result(
            self.name,
            observable_id,
            "enriched",
            utc_now(),
            data={"demo_score": note, "origine": "factice (POC EF-20)"},
        )


def create() -> DemoProvider:
    """Fabrique exigée pour ENRICHMENT_EXTRA_PROVIDERS (enrichment-api.md §5)."""
    return DemoProvider()
