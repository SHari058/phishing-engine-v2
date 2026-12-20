import math
from collections import Counter
from urllib.parse import urlparse

from app.preprocessing.url_processor import ProcessedURL

SUSPICIOUS_WORDS = (
    "login", "verify", "secure", "account", "update",
    "bank", "signin", "wallet", "confirm", "password", "auth",
)
BRAND_KEYWORDS = (
    "paypal", "apple", "google", "microsoft", "amazon",
    "netflix", "chase", "wellsfargo", "meta", "facebook",
)
SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".click", ".zip", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".buzz", ".work", ".rest",
)

FEATURE_NAMES = [
    "url_length",
    "dot_count",
    "hyphen_count",
    "subdomain_count",
    "is_https",
    "is_ip_based",
    "keyword_hits",
    "special_char_count",
    "encoding_depth",
    "host_length",
    "path_length",
    "query_length",
    "digit_count",
    "digit_ratio",
    "url_entropy",
    "host_entropy",
    "has_suspicious_tld",
    "brand_in_subdomain",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_features(purl: ProcessedURL) -> list[float]:
    url = purl.normalized_url
    url_lower = url.lower()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    subdomain = (purl.subdomain or "").lower()

    subdomain_count = len([s for s in subdomain.split(".") if s])
    special_chars = sum(1 for c in url if c in "@?-_=+&%~$!")
    keyword_hits = sum(1 for w in SUSPICIOUS_WORDS if w in url_lower)
    digit_count = sum(1 for c in url if c.isdigit())
    digit_ratio = digit_count / len(url) if url else 0.0
    has_suspicious_tld = 1.0 if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0.0
    brand_in_subdomain = 1.0 if any(b in subdomain for b in BRAND_KEYWORDS) else 0.0

    return [
        float(len(url)),
        float(url.count(".")),
        float(url.count("-")),
        float(subdomain_count),
        1.0 if purl.scheme == "https" else 0.0,
        1.0 if purl.is_ip_based else 0.0,
        float(keyword_hits),
        float(special_chars),
        float(purl.encoding_depth),
        float(len(host)),
        float(len(parsed.path)),
        float(len(parsed.query)),
        float(digit_count),
        round(digit_ratio, 6),
        round(_shannon_entropy(url), 6),
        round(_shannon_entropy(host), 6),
        has_suspicious_tld,
        brand_in_subdomain,
    ]
