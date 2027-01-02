from app.heuristics.rules import run_heuristics
from app.inspection.playwright_inspector import InspectionResult
from app.intelligence.threat_intel import IntelResult
from app.ml.classifier import MLPrediction
from app.preprocessing.url_processor import preprocess_url
from app.scoring.risk_engine import compute_risk


def _make_synthetic_url(sub_parts: list[str], root: str, tld: str, path: str) -> str:
    return f"https://{'.'.join(sub_parts)}.{root}.{tld}/{path}"


def test_typosquatting_and_brand_in_subdomain():
    synthetic = _make_synthetic_url(["paypal", "login", "verify-account"], "synthetic-host", "xyz", "signin")
    purl = preprocess_url(synthetic)
    types = {f.type for f in run_heuristics(purl)}
    assert "brand_in_subdomain" in types
    assert "suspicious_keywords" in types


def test_api_failure_never_returns_safe():
    purl = preprocess_url("https://" + ".".join(["valid-site", "org"]))
    intel = [
        IntelResult("google_safe_browsing", "unavailable", "Timeout"),
        IntelResult("urlhaus", "unavailable", "Connection error"),
    ]
    verdict = compute_risk(
        intel_results=intel,
        heuristic_findings=run_heuristics(purl),
        inspection=InspectionResult(performed=False),
        ml_pred=MLPrediction(available=False, model_version=None, phishing_probability=None),
    )
    assert verdict.verdict == "unknown"


def test_confirmed_threat_intel_scores_malicious():
    purl = preprocess_url("https://" + ".".join(["flagged-host", "test"]) + "/login")
    intel = [IntelResult("google_safe_browsing", "malicious", "Matched SOCIAL_ENGINEERING")]
    verdict = compute_risk(
        intel_results=intel,
        heuristic_findings=run_heuristics(purl),
        inspection=InspectionResult(performed=False),
        ml_pred=MLPrediction(available=False, model_version=None, phishing_probability=None),
    )
    assert verdict.verdict == "malicious"
    assert verdict.risk_score >= 80
