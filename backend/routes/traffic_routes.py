from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from capture.packet_capture import reset_capture_state
from database.connection import get_db
from models import Alert, MonitoringSession, TrafficFlow

router = APIRouter()


@router.get("/api/traffic")
@router.get("/api/flows")
def get_traffic(
    limit: int = Query(default=100, ge=1, le=500),
    status: str | None = None,
    protocol: str | None = None,
    db: Session = Depends(get_db),
):
    query = db.query(TrafficFlow)

    if protocol:
        query = query.filter(TrafficFlow.protocol == protocol.upper())

    if status:
        if status.lower() == "normal":
            query = query.filter(TrafficFlow.prediction.ilike("%benign%"))
        elif status.lower() in ("intrusion", "suspicious", "malicious"):
            query = query.filter(~TrafficFlow.prediction.ilike("%benign%"))

    total_count = query.count()
    flows = query.order_by(TrafficFlow.timestamp.desc()).limit(limit).all()
    flow_data = [f.to_dict() for f in flows]

    return {
        "count": len(flow_data),
        "total": total_count,
        "flows": flow_data,
        "traffic": flow_data,
    }


@router.get("/api/traffic/{flow_id}")
@router.get("/api/flows/{flow_id}")
def get_flow_detail(flow_id: int, db: Session = Depends(get_db)):
    flow = db.get(TrafficFlow, flow_id)
    if not flow:
        raise HTTPException(status_code=404, detail="Flow not found.")
    return flow.to_dict(include_features=True)


@router.delete("/api/traffic")
@router.delete("/api/flows")
def clear_traffic(db: Session = Depends(get_db)):
    reset_capture_state()
    db.query(Alert).delete(synchronize_session=False)
    count = db.query(TrafficFlow).delete(synchronize_session=False)
    db.query(MonitoringSession).delete(synchronize_session=False)
    db.commit()
    return {
        "message": f"Cleared {count} traffic flow record(s) and associated alerts.",
        "count": count,
    }
