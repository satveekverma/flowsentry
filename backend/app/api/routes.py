from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from backend.app.db.database import get_db
from backend.app.db.models import FlowRecord
from backend.app.ml.detector import ThreatDetector
from backend.app.schemas.flow import FlowAnalyzeRequest, FlowAnalyzeResponse

router = APIRouter()
_detector: ThreatDetector | None = None


def get_detector() -> ThreatDetector:
    global _detector
    if _detector is None:
        try:
            _detector = ThreatDetector()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Failed to initialize ThreatDetector: {exc}") from exc
    return _detector


@router.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/flows/analyze", response_model=FlowAnalyzeResponse)
def analyze_flow(payload: FlowAnalyzeRequest, db: Session = Depends(get_db)) -> FlowAnalyzeResponse:
    detector = get_detector()
    features = payload.to_feature_dict()
    result = detector.analyze_flow(features)

    record = FlowRecord(
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        src_port=payload.src_port,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        alert=result["alert"],
        severity=result["severity"],
        attack_category=result["attack_category"],
        confidence=result["confidence"],
        anomaly_score=result["anomaly_score"],
        is_anomaly=result["is_anomaly"],
        features=features,
        explanations=result["explanations"],
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return FlowAnalyzeResponse(**result)


@router.get("/flows")
def list_flows(limit: int = Query(default=20, ge=1, le=100), db: Session = Depends(get_db)) -> list[dict]:
    stmt = select(FlowRecord).order_by(FlowRecord.id.desc()).limit(limit)
    rows = db.scalars(stmt).all()
    return [
        {
            "id": row.id,
            "created_at": row.created_at.isoformat(),
            "src_ip": row.src_ip,
            "dst_ip": row.dst_ip,
            "alert": row.alert,
            "severity": row.severity,
            "attack_category": row.attack_category,
            "confidence": row.confidence,
            "anomaly_score": row.anomaly_score,
            "is_anomaly": row.is_anomaly,
            "explanations": row.explanations,
        }
        for row in rows
    ]
@router.get("/flows/stats")
def get_flow_stats(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.scalars(select(FlowRecord)).all()
    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    alert_count = 0
    for row in rows:
        if row.alert:
            alert_count += 1
        if row.severity in severity_counts:
            severity_counts[row.severity] += 1

    return {
        "total_flows": len(rows),
        "total_alerts": alert_count,
        "severity_counts": severity_counts,
    }