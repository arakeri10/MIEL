from collections import defaultdict, deque
from copy import deepcopy
from time import monotonic


class InMemoryEnrichmentCache:
    def __init__(self, ttl_seconds: float = 24 * 60 * 60):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be greater than zero")
        self.ttl_seconds = ttl_seconds
        self._entries: dict[tuple[str, str, str], tuple[float, dict]] = {}

    def get(self, key: tuple[str, str, str]) -> dict | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        created_at, result = entry
        if monotonic() - created_at >= self.ttl_seconds:
            del self._entries[key]
            return None
        cached = deepcopy(result)
        cached["cache_hit"] = True
        return cached

    def put(self, key: tuple[str, str, str], result: dict) -> None:
        self._entries[key] = (monotonic(), deepcopy(result))


class RateLimiter:
    def __init__(self, limits: dict[str, tuple[int, float]] | None = None):
        self.limits = limits or {}
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, provider: str) -> bool:
        limit = self.limits.get(provider)
        if limit is None:
            return True
        maximum, period = limit
        now = monotonic()
        requests = self._requests[provider]
        while requests and now - requests[0] >= period:
            requests.popleft()
        if len(requests) >= maximum:
            return False
        requests.append(now)
        return True


class EnrichmentService:
    def __init__(
        self,
        abuseipdb,
        virustotal,
        cache: InMemoryEnrichmentCache | None = None,
        rate_limiter: RateLimiter | None = None,
        retries: int = 0,
    ):
        if retries < 0:
            raise ValueError("retries must not be negative")
        self.abuseipdb = abuseipdb
        self.virustotal = virustotal
        self.cache = cache or InMemoryEnrichmentCache()
        self.rate_limiter = rate_limiter or RateLimiter()
        self.retries = retries

    @staticmethod
    def _providers(observable_type: str) -> list[str]:
        if observable_type == "ip":
            return ["abuseipdb", "virustotal"]
        if observable_type in {"url", "sha256"}:
            return ["virustotal"]
        raise ValueError(f"Unsupported observable type: {observable_type}")

    def _call_provider(self, provider: str, observable: dict) -> dict:
        method = {
            ("abuseipdb", "ip"): self.abuseipdb.check_ip,
            ("virustotal", "ip"): self.virustotal.check_ip,
            ("virustotal", "url"): self.virustotal.check_url,
            ("virustotal", "sha256"): self.virustotal.check_sha256,
        }[(provider, observable["type"])]
        return method(observable["id"], observable["normalized_value"])

    def _enrich_provider(self, provider: str, observable: dict) -> dict:
        key = (provider, observable["type"], observable["normalized_value"])
        cached = self.cache.get(key)
        if cached is not None:
            return cached

        if not self.rate_limiter.allow(provider):
            return {
                "observable_id": observable["id"],
                "provider": provider,
                "status": "quota_reached",
                "data": {},
                "error": "rate_limit",
                "cache_hit": False,
            }

        result = self._call_provider(provider, observable)
        attempts = 0
        while result.get("status") == "error" and attempts < self.retries:
            attempts += 1
            result = self._call_provider(provider, observable)
        if result.get("status") in {"enriched", "not_found"}:
            self.cache.put(key, result)
        return result

    def enrich(self, observables: list[dict]) -> list[dict]:
        """Enrich higher-value observables first and return normalized provider results."""
        priority = {"sha256": 0, "url": 1, "ip": 2}
        ordered = sorted(observables, key=lambda item: priority[item["type"]])
        results = []
        for observable in ordered:
            for provider in self._providers(observable["type"]):
                results.append(self._enrich_provider(provider, observable))
        return results
