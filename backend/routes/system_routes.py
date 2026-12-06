from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from database.connection import get_db
from detection.ml_engine import get_cyberpulse_ml_status
from models import (
    Alert,
    AttackType,
    Incident,
    NormalizedEvent,
    RemediationAction,
    TrafficFlow,
    VerificationRecord,
    get_or_create_settings,
)
from schemas import SettingsUpdateRequest

router = APIRouter()


@router.get("/api/statistics")
def get_statistics(db: Session = Depends(get_db)):
    total_flows = db.query(func.count(TrafficFlow.id)).scalar() or 0
    normal_flows = (
        db.query(func.count(TrafficFlow.id))
        .filter(TrafficFlow.prediction.ilike("%benign%"))
        .scalar()
        or 0
    )
    intrusions_detected = db.query(func.count(Alert.id)).scalar() or 0
    detection_rate = round((intrusions_detected / total_flows) * 100, 2) if total_flows > 0 else 0.0

    total_events = db.query(func.count(NormalizedEvent.id)).scalar() or 0
    live_events = db.query(func.count(NormalizedEvent.id)).filter(NormalizedEvent.mode == "live").scalar() or 0
    simulated_events = db.query(func.count(NormalizedEvent.id)).filter(NormalizedEvent.mode == "simulated").scalar() or 0

    total_incidents = db.query(func.count(Incident.id)).scalar() or 0
    open_incidents = db.query(func.count(Incident.id)).filter(Incident.status.in_(["Open", "Investigating", "Remediation Pending", "Approved"])).scalar() or 0
    contained_incidents = db.query(func.count(Incident.id)).filter(Incident.status == "Contained").scalar() or 0
    escalated_incidents = db.query(func.count(Incident.id)).filter(Incident.status == "Escalated").scalar() or 0

    pending_remediations = db.query(func.count(RemediationAction.id)).filter(RemediationAction.approval_status == "Pending Approval").scalar() or 0
    verifications_count = db.query(func.count(VerificationRecord.id)).scalar() or 0

    sev_rows = db.query(NormalizedEvent.severity, func.count(NormalizedEvent.id)).group_by(NormalizedEvent.severity).all()
    severity_distribution = {sev: cnt for sev, cnt in sev_rows}

    attack_rows = (
        db.query(AttackType.name, func.count(Alert.id))
        .join(Alert, Alert.attack_type_id == AttackType.id)
        .group_by(AttackType.name)
        .order_by(func.count(Alert.id).desc())
        .limit(15)
        .all()
    )
    attack_distribution = [{"name": name, "count": count} for name, count in attack_rows]

    recent_flows = db.query(TrafficFlow).order_by(TrafficFlow.timestamp.desc()).limit(25).all()
    timeline = []
    for f in reversed(recent_flows):
        is_normal = f.prediction.strip().lower() in ("benign", "normal")
        timeline.append({
            "timestamp": f.timestamp.strftime("%H:%M:%S") if f.timestamp else "",
            "packets": f.packet_count or 1,
            "bytes": f.byte_count or 0,
            "is_intrusion": not is_normal,
            "prediction": f.prediction,
        })

    return {
        "total_flows": total_flows,
        "normal_flows": normal_flows,
        "intrusions_detected": intrusions_detected,
        "detection_rate": detection_rate,
        "total_events": total_events,
        "live_events": live_events,
        "simulated_events": simulated_events,
        "total_incidents": total_incidents,
        "open_incidents": open_incidents,
        "contained_incidents": contained_incidents,
        "escalated_incidents": escalated_incidents,
        "pending_remediations": pending_remediations,
        "verifications_count": verifications_count,
        "severity_distribution": severity_distribution,
        "attack_distribution": attack_distribution,
        "timeline": timeline,
    }


@router.get("/api/model")
def get_model_info():
    ml_info = get_cyberpulse_ml_status()
    loaded = bool(ml_info.get("random_forest_loaded") and ml_info.get("isolation_forest_loaded"))
    return {
        "loaded": loaded,
        "dataset": ml_info.get("dataset", "CIC-IDS2017"),
        "model": "Isolation Forest + Random Forest + TreeSHAP",
        "runtime": "Scikit-learn",
        "input_features": len(ml_info.get("features", [])),
        "classes": ml_info.get("classes", []),
        "ml_pipeline": ml_info,
    }


@router.get("/api/settings")
@router.get("/api/system/settings")
def get_settings(db: Session = Depends(get_db)):
    settings = get_or_create_settings(db)
    return {"settings": settings.to_dict()}


@router.put("/api/settings")
@router.put("/api/system/settings")
def update_settings(payload: SettingsUpdateRequest, db: Session = Depends(get_db)):
    settings = get_or_create_settings(db)

    if payload.operatingMode in ("live", "demo"):
        settings.operating_mode = payload.operatingMode
    if payload.confidenceThreshold is not None:
        settings.confidence_threshold = max(0.01, min(1.0, float(payload.confidenceThreshold)))
    if payload.captureInterface is not None:
        settings.capture_interface = str(payload.captureInterface)
    if payload.promiscuousMode is not None:
        settings.promiscuous_mode = bool(payload.promiscuousMode)
    if payload.flowIdleTimeout is not None:
        settings.flow_idle_timeout = max(1, min(300, int(payload.flowIdleTimeout)))
    if payload.assetCriticality in ("Low", "Medium", "High", "Critical"):
        settings.asset_criticality = payload.assetCriticality
    if payload.collectWindowsLogs is not None:
        settings.collect_windows_logs = bool(payload.collectWindowsLogs)
    if payload.collectNetworkFlows is not None:
        settings.collect_network_flows = bool(payload.collectNetworkFlows)
    if payload.collectProcessEvents is not None:
        settings.collect_process_events = bool(payload.collectProcessEvents)
    if payload.correlationWindowSec is not None:
        settings.correlation_window_sec = int(payload.correlationWindowSec)
    if payload.autoRecommendRemediation is not None:
        settings.auto_recommend_remediation = bool(payload.autoRecommendRemediation)
    if payload.verificationThresholdPct is not None:
        settings.verification_threshold_pct = float(payload.verificationThresholdPct)
    if payload.popupNotificationsEnabled is not None:
        settings.popup_notifications_enabled = bool(payload.popupNotificationsEnabled)
    if payload.desktopNotificationsEnabled is not None:
        settings.desktop_notifications_enabled = bool(payload.desktopNotificationsEnabled)
    if payload.notificationMinRiskScore is not None:
        settings.notification_min_risk_score = max(0, min(100, int(payload.notificationMinRiskScore)))
    if payload.popupAutoDismissSec is not None:
        settings.popup_auto_dismiss_sec = max(0, min(60, int(payload.popupAutoDismissSec)))
    if payload.soundAlertsEnabled is not None:
        settings.sound_alerts_enabled = bool(payload.soundAlertsEnabled)

    db.commit()
    db.refresh(settings)

    return {
        "message": "CyberPulse configuration saved.",
        "settings": settings.to_dict(),
    }


@router.post("/api/settings/reset")
@router.post("/api/system/settings/reset")
def reset_settings(db: Session = Depends(get_db)):
    settings = get_or_create_settings(db)
    settings.operating_mode = "live"
    settings.confidence_threshold = 0.80
    settings.capture_interface = "default"
    settings.promiscuous_mode = True
    settings.flow_idle_timeout = 5
    settings.asset_criticality = "High"
    settings.collect_windows_logs = True
    settings.collect_network_flows = True
    settings.collect_process_events = True
    settings.correlation_window_sec = 300
    settings.auto_recommend_remediation = True
    settings.verification_threshold_pct = 60.0
    settings.popup_notifications_enabled = True
    settings.desktop_notifications_enabled = False
    settings.notification_min_risk_score = 0
    settings.popup_auto_dismiss_sec = 8
    settings.sound_alerts_enabled = False
    db.commit()
    db.refresh(settings)

    return {
        "message": "CyberPulse configuration reset to defaults.",
        "settings": settings.to_dict(),
    }
