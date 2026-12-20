from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048, examples=["https://example.com"])
    inspect_page: bool = False


class DetectionItem(BaseModel):
    type: str
    severity: str
    reason: str


class ScanResponse(BaseModel):
    scan_id: str
    url: str
    normalized_url: str
    verdict: str
    risk_score: int
    confidence: float
    detections: list[DetectionItem]
    intelligence_sources: list[dict]
    redirect_chain: list[str]
    recommended_action: str
