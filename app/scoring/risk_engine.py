from dataclasses import dataclass
from app.heuristics.rules import Finding
from app.inspection.playwright_inspector import InspectionResult
from app.intelligence.threat_intel import IntelResult
from app.ml.classifier import MLPrediction


@dataclass
class RiskVerdict:
    verdict: str
    risk_score: int
    confidence: float
    detections: list[dict]
    recommended_action: str


def compute_risk(
    intel_results: list[IntelResult],
    heuristic_findings: list[Finding],
    inspection: InspectionResult,
    ml_pred: MLPrediction,
) -> RiskVerdict:
    detections: list[dict] = []

    best_by_group: dict[str, Finding] = {}
    for f in heuristic_findings:
        detections.append({"type": f.type, "severity": f.severity, "reason": f.reason})
        if f.group not in best_by_group or f.weight > best_by_group[f.group].weight:
            best_by_group[f.group] = f

    score = sum(f.weight for f in best_by_group.values())

    confirmed_malicious_intel = [r for r in intel_results if r.status == "malicious"]
    available_intel = [r for r in intel_results if r.status in ("malicious", "clean")]
    if confirmed_malicious_intel:
        score = max(score + 50, 80)
        for r in confirmed_malicious_intel:
            detections.append({
                "type": f"threat_intel_{r.source}",
                "severity": "critical",
                "reason": r.details,
            })

    if inspection.performed:
        if inspection.has_password_field and inspection.external_form_action:
            score += 30
            detections.append({
                "type": "external_credential_form",
                "severity": "high",
                "reason": f"Login form submits credentials to a different host ({inspection.external_form_action}).",
            })
        elif inspection.has_password_field and best_by_group:
            score += 12
            detections.append({
                "type": "password_field_with_risk_signals",
                "severity": "medium",
                "reason": "Page requests a password alongside other suspicious URL indicators.",
            })

    if ml_pred.available and ml_pred.phishing_probability is not None:
        if ml_pred.phishing_probability >= 0.85:
            score += 20
            detections.append({
                "type": "ml_high_probability",
                "severity": "medium",
                "reason": f"ML classifier ({ml_pred.model_version}) estimated {ml_pred.phishing_probability:.0%} phishing likelihood.",
            })
        elif ml_pred.phishing_probability >= 0.65:
            score += 10
            detections.append({
                "type": "ml_moderate_probability",
                "severity": "low",
                "reason": f"ML classifier ({ml_pred.model_version}) estimated {ml_pred.phishing_probability:.0%} phishing likelihood.",
            })

    score = min(100, max(0, score))

    sources_present = (1 if available_intel else 0) + (1 if inspection.performed else 0) + (1 if ml_pred.available else 0)
    confidence = round(min(0.98, 0.45 + 0.17 * sources_present), 2)

    if not confirmed_malicious_intel and score < 30 and not available_intel and not inspection.performed:
        return RiskVerdict(
            verdict="unknown",
            risk_score=score,
            confidence=confidence,
            detections=detections,
            recommended_action="Caution: external threat feeds and live inspection were unavailable.",
        )

    if score >= 60:
        verdict = "malicious"
        action = "Block navigation immediately."
    elif score >= 30:
        verdict = "suspicious"
        action = "Block pending further verification."
    else:
        verdict = "safe"
        action = "Allow navigation."

    return RiskVerdict(
        verdict=verdict,
        risk_score=score,
        confidence=confidence,
        detections=detections,
        recommended_action=action,
    )
