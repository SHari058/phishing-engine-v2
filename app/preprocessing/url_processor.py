import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse, urlunparse
import tldextract

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}


@dataclass
class ProcessedURL:
    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    domain: str
    subdomain: str
    suffix: str
    path: str
    query: str
    port: int | None
    is_ip_based: bool
    is_shortener: bool
    encoding_depth: int
    has_userinfo: bool
    transformations: list[str] = field(default_factory=list)


def _detect_encoding_depth(raw: str, max_passes: int = 4) -> tuple[str, int]:
    current = raw
    depth = 0
    for _ in range(max_passes):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
        depth += 1
    return current, depth


def preprocess_url(raw_url: str) -> ProcessedURL:
    transformations: list[str] = []
    cleaned = raw_url.strip()
    if cleaned != raw_url:
        transformations.append("trimmed_whitespace")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", cleaned):
        cleaned = f"http://{cleaned}"
        transformations.append("prepended_default_scheme_http")

    _, depth = _detect_encoding_depth(cleaned)
    if depth > 0:
        transformations.append(f"percent_decoded_{depth}_pass")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    has_userinfo = parsed.username is not None or parsed.password is not None

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        if re.fullmatch(r"0x[0-9a-f]+|\d+", hostname):
            is_ip = True
            transformations.append("obfuscated_numeric_ip_detected")

    ext = tldextract.extract(hostname)
    registered_domain = ext.registered_domain.lower()
    is_shortener = registered_domain in URL_SHORTENERS

    port = parsed.port
    netloc = hostname
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{hostname}:{port}"

    normalized_url = urlunparse((scheme, netloc, parsed.path or "/", parsed.params, parsed.query, ""))
    if normalized_url != raw_url:
        transformations.append("normalized_components")

    return ProcessedURL(
        original_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        domain=ext.domain.lower(),
        subdomain=ext.subdomain.lower(),
        suffix=ext.suffix.lower(),
        path=parsed.path or "/",
        query=parsed.query or "",
        port=port,
        is_ip_based=is_ip,
        is_shortener=is_shortener,
        encoding_depth=depth,
        has_userinfo=has_userinfo,
        transformations=transformations,
    )
