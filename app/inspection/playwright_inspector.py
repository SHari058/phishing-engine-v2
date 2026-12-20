from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from app.core.config import settings
from app.security.ssrf_guard import SSRFBlockedError, resolve_and_validate


@dataclass
class InspectionResult:
    performed: bool
    final_url: str | None = None
    page_title: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    has_password_field: bool = False
    external_form_action: str | None = None
    external_script_count: int = 0
    blocked_requests: int = 0
    error: str | None = None


async def inspect_website(url: str) -> InspectionResult:
    if not settings.enable_playwright_inspection:
        return InspectionResult(performed=False, error="Inspection disabled by configuration")

    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return InspectionResult(performed=False, error="Playwright is not installed")

    try:
        resolve_and_validate(url)
    except SSRFBlockedError as exc:
        return InspectionResult(performed=False, error=f"SSRF blocked initial URL: {exc}")

    redirect_chain: list[str] = []
    blocked_requests = 0

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            context = await browser.new_context(
                accept_downloads=False,
                java_script_enabled=True,
                ignore_https_errors=False,
                user_agent="Mozilla/5.0 (compatible; PhishingEngineScanner/2.0)",
            )
            page = await context.new_page()

            async def route_guard(route):
                nonlocal blocked_requests
                req_url = route.request.url
                try:
                    resolve_and_validate(req_url)
                    await route.continue_()
                except SSRFBlockedError:
                    blocked_requests += 1
                    await route.abort("blockedbyclient")

            await page.route("**/*", route_guard)
            page.on(
                "response",
                lambda resp: redirect_chain.append(resp.url)
                if resp.status in (301, 302, 303, 307, 308) and len(redirect_chain) < settings.max_redirects + 1
                else None,
            )

            await page.goto(url, wait_until="domcontentloaded", timeout=settings.max_page_load_ms)
            final_url = page.url
            page_title = await page.title()
            html = await page.content()
            await context.close()
            await browser.close()

        soup = BeautifulSoup(html, "html.parser")
        has_password = soup.find("input", {"type": "password"}) is not None
        final_host = (urlparse(final_url).hostname or "").lower()
        external_form_action = None

        for form in soup.find_all("form"):
            action = form.get("action")
            if not action:
                continue
            target = urljoin(final_url, action)
            target_host = (urlparse(target).hostname or "").lower()
            if target_host and target_host != final_host:
                external_form_action = target
                break

        external_script_count = 0
        for script in soup.find_all("script", src=True):
            src_host = (urlparse(urljoin(final_url, script["src"])).hostname or "").lower()
            if src_host and src_host != final_host:
                external_script_count += 1

        return InspectionResult(
            performed=True,
            final_url=final_url,
            page_title=page_title[:200] if page_title else None,
            redirect_chain=redirect_chain,
            has_password_field=has_password,
            external_form_action=external_form_action,
            external_script_count=external_script_count,
            blocked_requests=blocked_requests,
        )
    except Exception as exc:
        return InspectionResult(
            performed=False,
            redirect_chain=redirect_chain,
            blocked_requests=blocked_requests,
            error=f"Inspection failed: {type(exc).__name__}",
        )
