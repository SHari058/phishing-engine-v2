import io
import re
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from pypdf import PdfReader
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


def _build_risk_drivers(feature_values: List[float], risk_score: int) -> List[Dict[str, Any]]:
    """Rank top 5 contributing features scaled proportionally to the overall risk score."""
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

    risk_factor = max(0.05, min(1.0, risk_score / 100.0))
    scored = []
    for name, val in zip(FEATURE_NAMES, feature_values):
        if name == "is_https":
            continue
        imp = float(importances.get(name, 0.05))
        norm = min(1.0, max(0.0, float(val) / scales.get(name, 10.0)))
        raw_strength = norm * (0.35 + imp * 3.5)
        pct = min(98, max(1, int(round(raw_strength * risk_factor * 100))))
        scored.append({"name": name, "pct": pct, "value": round(float(val), 4)})

    scored.sort(key=lambda x: x["pct"], reverse=True)
    return scored[:5]


def _locate_url_risks(purl: Any, detections: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Pinpoint exactly where in the URL (host, subdomain, TLD, path) each risk appears."""
    locations: List[Dict[str, str]] = []
    det_types = {d.get("type") for d in detections}

    if purl.is_ip_based or "ip_address_host" in det_types:
        locations.append({
            "part": "Host (IPv4 Address)",
            "value": purl.domain or purl.normalized_url,
            "severity": "high",
            "why": "Uses a raw IP address instead of a verified domain name, a common credential-trap tactic.",
        })
    if "brand_in_subdomain" in det_types and purl.subdomain:
        locations.append({
            "part": "Subdomain",
            "value": purl.subdomain,
            "severity": "high",
            "why": "Impersonates a trusted brand inside the subdomain while the real root domain is unrelated.",
        })
    elif "excessive_subdomains" in det_types and purl.subdomain:
        locations.append({
            "part": "Subdomain Nesting",
            "value": purl.subdomain,
            "severity": "medium",
            "why": "Deeply nested subdomains are frequently used to disguise the true destination host.",
        })
    if "suspicious_tld" in det_types and purl.tld:
        locations.append({
            "part": "Top-Level Domain (TLD)",
            "value": f".{purl.tld}",
            "severity": "medium",
            "why": "High-abuse disposable TLD commonly used for short-lived phishing campaigns.",
        })
    if "suspicious_keywords" in det_types:
        locations.append({
            "part": "URL Path / Query",
            "value": purl.path or purl.normalized_url,
            "severity": "medium",
            "why": "Contains high-risk credential or urgency keywords (e.g., login, verify, account, update).",
        })
    if not locations and ("ml_high_phishing_probability" in det_types or "ml_elevated_phishing_probability" in det_types):
        locations.append({
            "part": "Overall URL Structure",
            "value": purl.domain or purl.normalized_url,
            "severity": "high",
            "why": "Combined length, character entropy, and structural ratios closely match known phishing URLs.",
        })
    return locations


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
        if heuristic_score >= 40 and ml_prob >= 0.60:
            score = int(round(min(100.0, max(ml_points, 0.6 * ml_points + 0.65 * heuristic_score))))
        elif heuristic_score == 0 and ml_prob < 0.60:
            score = int(round(ml_points * 0.40))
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
        min(0.99, max(0.55, 0.55 + abs(ml_prob - 0.5) * 0.88)) if ml_pred.available else 0.60,
        2,
    )

    risk_drivers = _build_risk_drivers(feature_values, score)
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

    risk_locations = _locate_url_risks(purl, detections)

    return {
        "url": url,
        "verdict": verdict,
        "risk_score": score,
        "confidence": confidence,
        "ml_probability": round(ml_prob, 4),
        "decision": decision,
        "explanation": explanation,
        "risk_locations": risk_locations,
        "risk_drivers": risk_drivers,
        "detections": detections,
        "model_version": ml_pred.model_version or "xgboost_real_v3",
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




def _extract_pdf_text_and_links(file_bytes: bytes) -> tuple[str, List[str]]:
    """Extract readable text and embedded /URI hyperlink annotations from a PDF."""
    reader = PdfReader(io.BytesIO(file_bytes))
    chunks: List[str] = []
    uris: List[str] = []
    for page in reader.pages:
        txt = page.extract_text() or ""
        if txt:
            chunks.append(txt)
        annots = page.get("/Annots") or []
        for annot in annots:
            try:
                obj = annot.get_object()
                action = obj.get("/A")
                if action and "/URI" in action:
                    uri = str(action["/URI"]).strip()
                    if uri:
                        uris.append(uri)
            except Exception:
                continue
    return "\n".join(chunks), uris


def analyze_document_ai(combined_text: str, extra_uris: Optional[List[str]] = None) -> Dict[str, Any]:
    """Run AI URL + NLP scam-intent analysis on extracted document text and embedded links."""
    url_matches = re.findall(r"https?://[^\s<>\"')\]]+", combined_text, flags=re.IGNORECASE)
    raw_urls = [u.rstrip(".,;!?") for u in url_matches] + list(extra_uris or [])
    unique_urls: List[str] = []
    seen_u = set()
    for u in raw_urls:
        if u and u not in seen_u:
            seen_u.add(u)
            unique_urls.append(u)

    email_matches = list(dict.fromkeys(
        re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}", combined_text)
    ))

    lower = combined_text.lower()
    red_flags: List[Dict[str, str]] = []
    flag_score = 0

    def _snippet(pattern: str) -> str:
        m = re.search(pattern, combined_text, flags=re.IGNORECASE)
        if not m:
            return ""
        start = max(0, m.start() - 28)
        end = min(len(combined_text), m.end() + 36)
        return ("..." if start > 0 else "") + combined_text[start:end].replace("\n", " ").strip() + ("..." if end < len(combined_text) else "")

    p_deposit = r"deposit|security deposit|refundable|processing fee|registration fee|training fee|pay \$|wire transfer|gift card|crypto|upi|bank details"
    if re.search(p_deposit, lower):
        red_flags.append({
            "label": "Upfront Payment / Security Deposit Request",
            "severity": "high",
            "location": "Document Body (Payment Clause)",
            "excerpt": _snippet(p_deposit),
            "detail": "Legitimate employers never ask candidates to pay refundable deposits or processing fees.",
        })
        flag_score += 55

    p_cred = r"password|otp|pin|cvv|ssn|aadhaar|pan card|verify your account|confirm your identity|login to claim"
    if re.search(p_cred, lower):
        red_flags.append({
            "label": "Credential or Sensitive Identity Harvesting",
            "severity": "high",
            "location": "Document Body (Data Request)",
            "excerpt": _snippet(p_cred),
            "detail": "Document requests sensitive credentials, OTPs, or identity verification.",
        })
        flag_score += 40

    p_urg = r"within 24 hours|within 48 hours|urgent|immediately|expires today|act now|account suspended|final notice"
    if re.search(p_urg, lower):
        red_flags.append({
            "label": "Artificial Urgency / Pressure Language",
            "severity": "medium",
            "location": "Document Body (Deadline / Warning)",
            "excerpt": _snippet(p_urg),
            "detail": "Uses tight deadlines to pressure the reader into acting without verifying.",
        })
        flag_score += 25

    free_emails = [e for e in email_matches if re.search(r"@(gmail|yahoo|outlook|hotmail|protonmail)\.", e, re.IGNORECASE)]
    if free_emails:
        red_flags.append({
            "label": "Recruiter / Sender Using Free Webmail Domain",
            "severity": "medium",
            "location": "Sender / Reply-To Address",
            "excerpt": ", ".join(free_emails[:3]),
            "detail": "Official corporate offers come from verified company domains, not free webmail.",
        })
        flag_score += 25

    p_hook = r"congratulations|selected|offer letter|shortlisted|job offer|winner"
    if re.search(p_hook, lower) and (unique_urls or flag_score > 0):
        red_flags.append({
            "label": "Unsolicited Offer / Reward Hook with External Action",
            "severity": "low",
            "location": "Document Opening / Header",
            "excerpt": _snippet(p_hook),
            "detail": "Combines flattering selection language with external links or payment/data requests.",
        })
        flag_score += 15

    scanned_links = [analyze_url_hybrid(u) for u in unique_urls[:20]]
    max_url_risk = max((s["risk_score"] for s in scanned_links), default=0)

    combined_risk = max(max_url_risk, flag_score)
    if max_url_risk >= 30 and flag_score >= 25:
        combined_risk = max(combined_risk, min(100, max_url_risk + 25))
    combined_risk = min(100, combined_risk)

    verdict = "malicious" if combined_risk >= 60 else "suspicious" if combined_risk >= 30 else "safe"

    if verdict == "malicious":
        decision = "High Risk — Likely Phishing / Scam Document"
        flag_names = ", ".join(f["label"] for f in red_flags[:3])
        ai_explanation = (
            f"AI Risk Assessment ({combined_risk}/100): This document exhibits strong scam/phishing indicators"
            + (f" ({flag_names}). " if flag_names else ". ")
            + (f"Embedded links scored up to {max_url_risk}/100 risk. " if scanned_links else "")
            + "Do NOT send money, share personal details, or click any links inside this document."
        )
    elif verdict == "suspicious":
        decision = "Caution — Suspicious Document Signals Detected"
        flag_names = ", ".join(f["label"] for f in red_flags[:2])
        ai_explanation = (
            f"AI Risk Assessment ({combined_risk}/100): Suspicious patterns were found"
            + (f" ({flag_names}). " if flag_names else ". ")
            + "Verify the sender independently through the company's official website before responding."
        )
    else:
        decision = "Low Risk — No Phishing or Scam Indicators Found"
        ai_explanation = (
            f"AI Risk Assessment ({combined_risk}/100): No malicious links or common job-scam red flags "
            f"were detected in the extracted text."
        )

    return {
        "verdict": verdict,
        "risk_score": combined_risk,
        "decision": decision,
        "ai_explanation": ai_explanation,
        "red_flags": red_flags,
        "emails": email_matches,
        "scanned_links": scanned_links,
        "extracted_text_preview": combined_text[:600],
    }


@app.post("/api/v1/scan-document")
async def scan_document(
    text: str = Form(default=""),
    file: Optional[UploadFile] = File(default=None),
    authorization: Optional[str] = Header(default=None),
):
    extracted_text = ""
    extra_uris: List[str] = []
    filename = None

    if file is not None:
        filename = file.filename
        raw_bytes = await file.read()
        lower_name = (file.filename or "").lower()
        if lower_name.endswith(".pdf") or file.content_type == "application/pdf":
            try:
                extracted_text, extra_uris = _extract_pdf_text_and_links(raw_bytes)
            except Exception:
                extracted_text = raw_bytes.decode("utf-8", errors="ignore")
        else:
            extracted_text = raw_bytes.decode("utf-8", errors="ignore")

    combined_text = "\n".join(part for part in [extracted_text.strip(), (text or "").strip()] if part)
    if not combined_text and not extra_uris:
        raise HTTPException(
            status_code=400,
            detail="Could not extract readable text from the file. For image screenshots, please paste the text or link below.",
        )

    result = analyze_document_ai(combined_text, extra_uris=extra_uris)
    result["filename"] = filename

    auth_user = get_user_by_token(_extract_bearer(authorization))
    if auth_user:
        for link in result["scanned_links"]:
            log_scan(
                url=link["url"],
                verdict=link["verdict"],
                risk_score=link["risk_score"],
                confidence=link.get("confidence"),
                detections=link.get("detections", []),
                source="document_scanner",
                user_email=auth_user["email"],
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
