from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from database.connection import get_db
from models import Alert
from schemas import AlertStatusUpdateRequest

router = APIRouter(prefix="/api/alerts")


@router.get("")
def get_alerts(
    status: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if status and status.upper() != "ALL":
        query = query.filter(Alert.status.ilike(status))

    total_count = query.count()
    alerts = query.order_by(Alert.timestamp.desc()).limit(limit).all()
    alert_list = [a.to_dict() for a in alerts]

    return {
        "count": len(alert_list),
        "total": total_count,
        "alerts": alert_list,
    }


@router.get("/{alert_id}")
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    data = alert.to_dict()
    if alert.traffic_flow:
        data["flow"] = alert.traffic_flow.to_dict(include_features=True)
    return data


@router.patch("/{alert_id}")
def update_alert(alert_id: int, payload: AlertStatusUpdateRequest, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")

    allowed_statuses = {"New", "Acknowledged", "Unresolved", "Investigating", "Resolved", "False Positive"}
    status = payload.status if payload.status in allowed_statuses else "Acknowledged"
    alert.status = status
    db.commit()
    db.refresh(alert)

    return {
        "message": f"Alert {alert.id} status updated to {status}.",
        "alert": alert.to_dict(),
    }


@router.patch("/{alert_id}/resolve")
def resolve_single_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    alert.status = "Acknowledged"
    db.commit()
    db.refresh(alert)
    return {
        "message": f"Alert {alert.id} marked as Acknowledged.",
        "alert": alert.to_dict(),
    }


@router.post("/resolve-all")
def resolve_all_alerts(db: Session = Depends(get_db)):
    unresolved = db.query(Alert).filter(Alert.status.in_(["New", "Unresolved", "Investigating"])).all()
    count = len(unresolved)
    for a in unresolved:
        a.status = "Acknowledged"
    db.commit()
    return {
        "message": f"All {count} intrusion alerts have been acknowledged.",
        "resolved_count": count,
    }


@router.delete("/resolved")
def clear_resolved_alerts(db: Session = Depends(get_db)):
    count = db.query(Alert).filter(Alert.status.in_(["Acknowledged", "Resolved", "False Positive"])).delete(synchronize_session=False)
    db.commit()
    return {
        "message": f"Cleared {count} acknowledged alert(s) from database.",
        "cleared_count": count,
    }


@router.delete("/{alert_id}")
def delete_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    db.delete(alert)
    db.commit()
    return {"message": f"Alert {alert_id} deleted successfully."}


@router.delete("")
def clear_all_alerts(db: Session = Depends(get_db)):
    count = db.query(Alert).delete(synchronize_session=False)
    db.commit()
    return {
        "message": f"Cleared all {count} alert(s) from database.",
        "cleared_count": count,
    }
