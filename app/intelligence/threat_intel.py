import asyncio
import base64
import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import httpx
from app.core.cache import CacheBackend
from app.core.config import settings


@dataclass
class IntelResult:
    source: str
    status: str  # "malicious" | "clean" | "unavailable" | "unconfigured"
    details: str
    checked_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ThreatIntelligenceClient:
    def __init__(self, timeout: float | None = None, cache: CacheBackend | None = None):
        self.timeout = timeout or settings.request_timeout_seconds
        self.cache = cache or CacheBackend()

    async def check_all(self, url: str) -> list[IntelResult]:
        cache_key = "intel:" + hashlib.sha256(url.encode("utf-8")).hexdigest()
        cached = await self.cache.get_json(cache_key)
        if cached:
            return [IntelResult(**item) for item in cached]

        tasks = [
            self._check_google_safe_browsing(url),
            self._check_urlhaus(url),
        ]
        if settings.virustotal_api_key:
            tasks.append(self._check_virustotal(url))
        if settings.urlscan_api_key:
            tasks.append(self._check_urlscan(url))

        results = await asyncio.gather(*tasks)
        # Only cache if at least one feed responded cleanly or maliciously
        if any(r.status in ("malicious", "clean") for r in results):
            await self.cache.set_json(cache_key, [asdict(r) for r in results], ttl_seconds=300)
        return results

    async def _check_google_safe_browsing(self, url: str) -> IntelResult:
        if not settings.google_safe_browsing_api_key:
            return IntelResult("google_safe_browsing", "unconfigured", "API key not configured")
        endpoint = (
            "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            f"?key={settings.google_safe_browsing_api_key}"
        )
        payload = {
            "client": {"clientId": "phishing-engine", "clientVersion": "2.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(endpoint, json=payload)
                resp.raise_for_status()
                data = resp.json()
                if data.get("matches"):
                    threat_types = sorted({m.get("threatType", "UNKNOWN") for m in data["matches"]})
                    return IntelResult("google_safe_browsing", "malicious", f"Matched: {', '.join(threat_types)}")
                return IntelResult("google_safe_browsing", "clean", "No matches found")
        except (httpx.HTTPError, ValueError) as exc:
            return IntelResult("google_safe_browsing", "unavailable", f"Lookup failed: {type(exc).__name__}")

    async def _check_urlhaus(self, url: str) -> IntelResult:
        headers = {"Auth-Key": settings.urlhaus_auth_key} if settings.urlhaus_auth_key else {}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                status = data.get("query_status")
                if status == "ok":
                    return IntelResult("urlhaus", "malicious", f"Listed on URLhaus ({data.get('threat', 'malware')})")
                if status == "no_results":
                    return IntelResult("urlhaus", "clean", "Not listed on URLhaus")
                return IntelResult("urlhaus", "unavailable", f"Unexpected status: {status}")
        except (httpx.HTTPError, ValueError) as exc:
            return IntelResult("urlhaus", "unavailable", f"Lookup failed: {type(exc).__name__}")

    async def _check_virustotal(self, url: str) -> IntelResult:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        headers = {"x-apikey": settings.virustotal_api_key}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
                if resp.status_code == 404:
                    return IntelResult("virustotal", "clean", "URL not previously analyzed")
                resp.raise_for_status()
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = int(stats.get("malicious", 0))
                if malicious >= 2:
                    return IntelResult("virustotal", "malicious", f"Flagged malicious by {malicious} engines")
                return IntelResult("virustotal", "clean", f"Malicious detections: {malicious}")
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            return IntelResult("virustotal", "unavailable", f"Lookup failed: {type(exc).__name__}")

    async def _check_urlscan(self, url: str) -> IntelResult:
        headers = {"API-Key": settings.urlscan_api_key}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get("https://urlscan.io/api/v1/search/", params={"q": f'page.url:"{url}"'}, headers=headers)
                resp.raise_for_status()
                results = resp.json().get("results", [])
                malicious = any(r.get("verdicts", {}).get("overall", {}).get("malicious") for r in results)
                if malicious:
                    return IntelResult("urlscan", "malicious", "Marked malicious in urlscan.io history")
                return IntelResult("urlscan", "clean", f"Checked {len(results)} prior urlscan.io records")
        except (httpx.HTTPError, ValueError) as exc:
            return IntelResult("urlscan", "unavailable", f"Lookup failed: {type(exc).__name__}")
