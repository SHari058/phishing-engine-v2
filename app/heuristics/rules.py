import difflib
import re
from dataclasses import dataclass
from app.preprocessing.url_processor import ProcessedURL

PROTECTED_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "netflix",
    "meta", "facebook", "instagram", "linkedin", "github", "dropbox",
    "chase", "wellsfargo", "citibank", "hdfcbank", "icicibank", "sbi",
}

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification", "account", "secure",
    "update", "confirm", "banking", "wallet", "password", "suspend", "unlock",
}

SUSPICIOUS_PORTS = {8080, 8443, 8888, 22, 23, 21, 3389, 4444}


@dataclass
class Finding:
    type: str
    severity: str
    weight: int
    group: str
    reason: str


def run_heuristics(purl: ProcessedURL, redirect_chain: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    redirect_chain = redirect_chain or []

    if purl.is_ip_based:
        findings.append(Finding(
            type="ip_based_url",
            severity="high",
            weight=25,
            group="host_identity",
            reason=f"URL uses an IP address ({purl.hostname}) instead of a registered domain name.",
        ))

    if purl.has_userinfo:
        findings.append(Finding(
            type="userinfo_obfuscation",
            severity="high",
            weight=28,
            group="url_structure",
            reason="URL contains '@' userinfo syntax commonly used to disguise the true destination host.",
        ))

    if "xn--" in purl.hostname:
        findings.append(Finding(
            type="punycode_idn",
            severity="medium",
            weight=20,
            group="homograph",
            reason="Hostname uses Punycode (xn--), which can be abused for homograph/lookalike attacks.",
        ))

    if purl.domain and purl.domain not in PROTECTED_BRANDS:
        for brand in PROTECTED_BRANDS:
            ratio = difflib.SequenceMatcher(None, purl.domain, brand).ratio()
            if 0.78 <= ratio < 1.0 and abs(len(purl.domain) - len(brand)) <= 2:
                findings.append(Finding(
                    type="typosquatting",
                    severity="medium",
                    weight=22,
                    group="brand_abuse",
                    reason=f"Registered domain '{purl.domain}' closely resembles protected brand '{brand}'.",
                ))
                break

    if purl.subdomain:
        sub_tokens = re.split(r"[.\-]", purl.subdomain)
        matched_brands = [b for b in PROTECTED_BRANDS if b in sub_tokens]
        if matched_brands and purl.domain not in PROTECTED_BRANDS:
            findings.append(Finding(
                type="brand_in_subdomain",
                severity="high",
                weight=26,
                group="brand_abuse",
                reason=f"Protected brand '{matched_brands[0]}' appears in subdomain of unrelated domain '{purl.domain}'.",
            ))

    subdomain_count = len([p for p in purl.subdomain.split(".") if p])
    if subdomain_count >= 3:
        findings.append(Finding(
            type="excessive_subdomains",
            severity="low",
            weight=10,
            group="url_structure",
            reason=f"URL uses {subdomain_count} subdomain levels, which is unusually deep.",
        ))

    if len(purl.original_url) > 100:
        findings.append(Finding(
            type="long_url",
            severity="low",
            weight=8,
            group="url_length",
            reason=f"URL length ({len(purl.original_url)} chars) exceeds typical safe threshold.",
        ))

    if purl.encoding_depth >= 2:
        findings.append(Finding(
            type="nested_url_encoding",
            severity="medium",
            weight=16,
            group="obfuscation",
            reason=f"URL uses nested percent-encoding (depth {purl.encoding_depth}), indicating possible evasion.",
        ))

    if purl.port and purl.port in SUSPICIOUS_PORTS:
        findings.append(Finding(
            type="suspicious_port",
            severity="medium",
            weight=15,
            group="network",
            reason=f"URL targets non-standard port {purl.port}.",
        ))

    if purl.is_shortener:
        findings.append(Finding(
            type="url_shortener",
            severity="low",
            weight=10,
            group="obfuscation",
            reason="URL uses a link-shortening service that hides the final destination.",
        ))

    full_text = f"{purl.subdomain} {purl.path}".lower()
    hits = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in full_text})
    if len(hits) >= 2:
        findings.append(Finding(
            type="suspicious_keywords",
            severity="low",
            weight=12,
            group="keywords",
            reason=f"URL contains multiple credential-related keywords: {', '.join(hits[:5])}.",
        ))

    if len(redirect_chain) >= 3:
        findings.append(Finding(
            type="multi_hop_redirect",
            severity="medium",
            weight=18,
            group="redirects",
            reason=f"URL underwent {len(redirect_chain)} redirects before reaching its final destination.",
        ))

    return findings
