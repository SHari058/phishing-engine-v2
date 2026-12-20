import json
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.schemas import ScanRequest, ScanResponse
from app.database.models import DetectionFinding, DomainReputation, ScanRecord, URLIntelligenceResult
from app.database.session import get_db
from app.heuristics.rules import run_heuristics
from app.inspection.playwright_inspector import InspectionResult, inspect_website
from app.intelligence.threat_intel import ThreatIntelligenceClient
from app.ml.classifier import PhishingMLClassifier
from app.preprocessing.url_processor import preprocess_url
from app.scoring.risk_engine import compute_risk
from app.security.rate_limit import rate_limiter
from app.security.ssrf_guard import SSRFBlockedError, resolve_and_validate

router = APIRouter(prefix="/api/v1", tags=["phishing-engine"])

_intel_client = ThreatIntelligenceClient()
_ml_classifier = PhishingMLClassifier()


@router.post("/scan", response_model=ScanResponse)
async def scan_url(req: ScanRequest, request: Request, db: AsyncSession = Depends(get_db)) -> ScanResponse:
    await rate_limiter.check(request)
    purl = preprocess_url(req.url)

    if req.inspect_page:
        try:
            resolve_and_validate(purl.normalized_url)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=f"URL blocked by security policy: {exc}") from exc

    intel_results = await _intel_client.check_all(purl.normalized_url)
    inspection = (
        await inspect_website(purl.normalized_url)
        if req.inspect_page
        else InspectionResult(performed=False, error="Page inspection not requested")
    )
    heuristic_findings = run_heuristics(purl, redirect_chain=inspection.redirect_chain)
    ml_pred = _ml_classifier.predict(purl)
    verdict = compute_risk(intel_results, heuristic_findings, inspection, ml_pred)

    scan_id = str(uuid4())
    record = ScanRecord(
        scan_id=scan_id,
        original_url=purl.original_url,
        normalized_url=purl.normalized_url,
        verdict=verdict.verdict,
        risk_score=verdict.risk_score,
        confidence=verdict.confidence,
        recommended_action=verdict.recommended_action,
        redirect_chain_json=json.dumps(inspection.redirect_chain),
    )
    for d in verdict.detections:
        record.findings.append(DetectionFinding(finding_type=d["type"], severity=d["severity"], reason=d["reason"]))
    for r in intel_results:
        record.intel_results.append(
            URLIntelligenceResult(source=r.source, status=r.status, details=r.details, checked_at=r.checked_at)
        )

    db.add(record)
    if purl.domain:
        rep = await db.get(DomainReputation, purl.domain)
        if rep:
            rep.last_verdict = verdict.verdict
            rep.last_score = verdict.risk_score
            rep.scan_count += 1
        else:
            db.add(DomainReputation(domain=purl.domain, last_verdict=verdict.verdict, last_score=verdict.risk_score, scan_count=1))

    await db.commit()

    return ScanResponse(
        scan_id=scan_id,
        url=purl.original_url,
        normalized_url=purl.normalized_url,
        verdict=verdict.verdict,
        risk_score=verdict.risk_score,
        confidence=verdict.confidence,
        detections=verdict.detections,
        intelligence_sources=[
            {"source": r.source, "status": r.status, "details": r.details, "checked_at": r.checked_at}
            for r in intel_results
        ],
        redirect_chain=inspection.redirect_chain,
        recommended_action=verdict.recommended_action,
    )


@router.get("/scan/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> ScanResponse:
    stmt = (
        select(ScanRecord)
        .options(selectinload(ScanRecord.findings), selectinload(ScanRecord.intel_results))
        .where(ScanRecord.scan_id == scan_id)
    )
    record = (await db.execute(stmt)).scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="Scan ID not found")
    return ScanResponse(
        scan_id=record.scan_id,
        url=record.original_url,
        normalized_url=record.normalized_url,
        verdict=record.verdict,
        risk_score=record.risk_score,
        confidence=record.confidence,
        detections=[{"type": f.finding_type, "severity": f.severity, "reason": f.reason} for f in record.findings],
        intelligence_sources=[
            {"source": r.source, "status": r.status, "details": r.details, "checked_at": r.checked_at}
            for r in record.intel_results
        ],
        redirect_chain=json.loads(record.redirect_chain_json or "[]"),
        recommended_action=record.recommended_action,
    )


@router.get("/health")
async def health(db: AsyncSession = Depends(get_db)) -> dict:
    await db.execute(select(1))
    return {"status": "ok", "database": "connected"}


@router.get("/stats")
async def stats(db: AsyncSession = Depends(get_db)) -> dict:
    total = (await db.execute(select(func.count(ScanRecord.scan_id)))).scalar_one()
    rows = (await db.execute(select(ScanRecord.verdict, func.count()).group_by(ScanRecord.verdict))).all()
    return {"total_scans": total, "verdicts": {verdict: count for verdict, count in rows}}


@router.get("/engine/status")
async def engine_status() -> dict:
    _ml_classifier.reload()
    return {
        "preprocessing": "available",
        "heuristics": "available",
        "database": "connected",
        "ml_classifier": "available" if _ml_classifier.model is not None else "fallback_unloaded",
        "ml_model_version": _ml_classifier.model_version,
        "ml_metrics": _ml_classifier.metrics,
        "playwright_inspection": "configured",
    }
