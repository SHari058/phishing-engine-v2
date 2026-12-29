from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.heuristics.rules import run_heuristics
from app.history import (
    authenticate_user,
    clear_history,
    get_history,
    get_user_by_token,
    init_db,
    log_scan,
    register_user,
    revoke_token,
)
from app.ml.classifier import PhishingMLClassifier
from app.ml.features import FEATURE_NAMES, extract_features
from app.preprocessing.url_processor import preprocess_url

app = FastAPI(title="Hybrid Phishing Detection Engine v2", version="2.0.0")

# Allow Chrome extension and local/deployed React dashboard to communicate with the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize SQLite database (scans, users, sessions) and load trained ML model on startup
init_db()
_ml_classifier = PhishingMLClassifier()


class ScanRequest(BaseModel):
    url: str
    inspect_page: bool = False
    user_email: str = "legacy@local"


class RegisterRequest(BaseModel):
    full_name: str = ""
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


def _extract_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _require_user(authorization: Optional[str]) -> Dict[str, str]:
    token = _extract_bearer(authorization)
    user = get_user_by_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required. Please log in with valid credentials.")
    return user


def _build_risk_drivers(feature_values: List[float]) -> List[Dict[str, Any]]:
    """Rank top 5 contributing features using model importances + normalized feature activity."""
    importances = {}
    if _ml_classifier.model is not None and hasattr(_ml_classifier.model, "feature_importances_"):
        importances = dict(zip(FEATURE_NAMES, _ml_classifier.model.feature_importances_))

    scales = {
        "url_length": 120.0,
        "dot_count": 5.0,
        "hyphen_count": 5.0,
        "subdomain_count": 3.0,
        "is_https": 1.0,
        "is_ip_based": 1.0,
        "keyword_hits": 3.0,
        "special_char_count": 10.0,
        "encoding_depth": 2.0,
        "host_length": 50.0,
        "path_length": 60.0,
        "query_length": 60.0,
        "digit_count": 15.0,
        "digit_ratio": 0.35,
        "url_entropy": 5.0,
        "host_entropy": 4.5,
        "has_suspicious_tld": 1.0,
        "brand_in_subdomain": 1.0,
    }

    scored = []
    for name, val in zip(FEATURE_NAMES, feature_values):
        if name == "is_https":
            continue
        imp = float(importances.get(name, 0.05))
        norm = min(1.0, max(0.0, float(val) / scales.get(name, 10.0)))
        contribution = norm * (0.4 + imp * 4.0)
        pct = min(98, max(2, int(round(contribution * 100))))
        scored.append({"name": name, "pct": pct, "value": round(float(val), 4)})

    scored.sort(key=lambda x: x["pct"], reverse=True)
    return scored[:5]


def analyze_url_hybrid(url: str) -> Dict[str, Any]:
    """Run URL preprocessing, 18-feature ML model, and heuristic rules with explainable decision."""
    purl = preprocess_url(url)
    feature_values = extract_features(purl)
    heuristic_findings = run_heuristics(purl)
    ml_pred = _ml_classifier.predict(purl)

    detections: List[Dict[str, str]] = []
    best_by_group: Dict[str, Any] = {}
    for f in heuristic_findings:
        detections.append({"type": f.type, "severity": f.severity, "reason": f.reason})
        if f.group not in best_by_group or f.weight > best_by_group[f.group].weight:
            best_by_group[f.group] = f

    heuristic_score = sum(f.weight for f in best_by_group.values())
    ml_prob = ml_pred.phishing_probability if ml_pred.available and ml_pred.phishing_probability is not None else 0.0

    if ml_pred.available:
        ml_points = ml_prob * 100.0
        if heuristic_score >= 40 and ml_prob >= 0.65:
            score = int(round(min(100.0, max(ml_points, 0.6 * ml_points + 0.65 * heuristic_score))))
        elif heuristic_score == 0 and ml_prob < 0.45:
            score = int(round(ml_points * 0.45))
        else:
            score = int(round(min(100.0, 0.65 * ml_points + 0.55 * heuristic_score)))

        if ml_prob >= 0.80:
            detections.append({
                "type": "ml_high_phishing_probability",
                "severity": "high",
                "reason": f"{ml_pred.model_version} predicted {ml_prob:.1%} phishing probability.",
            })
        elif ml_prob >= 0.55:
            detections.append({
                "type": "ml_elevated_phishing_probability",
                "severity": "medium",
                "reason": f"{ml_pred.model_version} predicted {ml_prob:.1%} phishing probability.",
            })
    else:
        score = min(100, heuristic_score)

    score = max(0, min(100, score))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 30 else "safe"
    confidence = round(
        max(0.65, min(0.99, abs(ml_prob - 0.5) * 2 * 0.35 + (0.64 if ml_pred.available else 0.45))),
        2,
    )

    risk_drivers = _build_risk_drivers(feature_values)
    top_driver_names = ", ".join(d["name"] for d in risk_drivers[:3])

    if verdict == "malicious":
        decision = "Block Immediately — High-Risk Phishing URL"
        reasons = [d["reason"] for d in detections[:3] if d.get("reason")]
        explanation = (
            f"Flagged as malicious (risk {score}/100, ML probability {ml_prob:.1%}). "
            + (" ".join(reasons) if reasons else f"Top risk drivers: {top_driver_names}.")
        )
    elif verdict == "suspicious":
        decision = "Proceed with Caution — Suspicious Signals Detected"
        reasons = [d["reason"] for d in detections[:2] if d.get("reason")]
        explanation = (
            f"Marked suspicious (risk {score}/100, ML probability {ml_prob:.1%}). "
            + (" ".join(reasons) if reasons else f"Elevated lexical indicators: {top_driver_names}.")
        )
    else:
        decision = "Safe to Visit — Benign URL Structure"
        explanation = (
            f"Verified safe (risk {score}/100, ML phishing probability {ml_prob:.1%}) "
            f"with no high-risk phishing heuristics triggered."
        )

    return {
        "url": url,
        "verdict": verdict,
        "risk_score": score,
        "confidence": confidence,
        "ml_probability": round(ml_prob, 4),
        "decision": decision,
        "explanation": explanation,
        "risk_drivers": risk_drivers,
        "detections": detections,
        "model_version": ml_pred.model_version or "xgboost_real_v2",
    }


@app.get("/api/v1/engine/status")
def engine_status():
    return {
        "status": "online",
        "model_version": _ml_classifier.model_version or "xgboost_real_v2",
        "model_loaded": _ml_classifier.model is not None,
        "features": len(FEATURE_NAMES),
        "metrics": _ml_classifier.metrics,
    }


@app.post("/api/v1/auth/register")
def auth_register(payload: RegisterRequest):
    user, token, err = register_user(payload.full_name, payload.email, payload.password)
    if err:
        raise HTTPException(status_code=400, detail=err)
    return {"token": token, "user": user}


@app.post("/api/v1/auth/login")
def auth_login(payload: LoginRequest):
    user, token, err = authenticate_user(payload.email, payload.password)
    if err:
        raise HTTPException(status_code=401, detail=err)
    return {"token": token, "user": user}


@app.post("/api/v1/auth/logout")
def auth_logout(authorization: Optional[str] = Header(default=None)):
    revoke_token(_extract_bearer(authorization))
    return {"status": "logged_out"}


@app.get("/api/v1/auth/me")
def auth_me(authorization: Optional[str] = Header(default=None)):
    user = _require_user(authorization)
    return {"user": user}


@app.post("/api/v1/scan")
def scan_url(
    payload: ScanRequest,
    authorization: Optional[str] = Header(default=None),
):
    result = analyze_url_hybrid(payload.url)
    auth_user = get_user_by_token(_extract_bearer(authorization))
    owner_email = (
        auth_user["email"]
        if auth_user
        else (payload.user_email or "legacy@local").strip().lower()
    )

    log_scan(
        url=payload.url,
        verdict=result.get("verdict", "unknown"),
        risk_score=result.get("risk_score", 0),
        confidence=result.get("confidence"),
        detections=result.get("detections", []),
        source="ml_hybrid_engine",
        user_email=owner_email,
    )
    return result


@app.get("/api/v1/history")
def read_scan_history(
    limit: int = Query(100, ge=1, le=500),
    verdict: Optional[str] = None,
    authorization: Optional[str] = Header(default=None),
):
    # Strictly scope history to the authenticated user's token
    user = _require_user(authorization)
    return {"items": get_history(limit=limit, verdict=verdict, user_email=user["email"])}


@app.delete("/api/v1/history")
def wipe_scan_history(
    authorization: Optional[str] = Header(default=None),
):
    user = _require_user(authorization)
    clear_history(user_email=user["email"])
    return {"status": "cleared", "user_email": user["email"]}
