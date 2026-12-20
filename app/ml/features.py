from app.preprocessing.url_processor import ProcessedURL

SUSPICIOUS_WORDS = ("login", "verify", "secure", "account", "update", "bank", "signin", "wallet")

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
]


def extract_features(purl: ProcessedURL) -> list[float]:
    url = purl.normalized_url
    subdomain_count = len([s for s in purl.subdomain.split(".") if s])
    special_chars = sum(1 for c in url if c in "@?-_=+&%~$!")
    keyword_hits = sum(1 for w in SUSPICIOUS_WORDS if w in url.lower())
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
    ]
