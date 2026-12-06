from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from capture.packet_capture import get_capture_status, reset_capture_state, start_capture, stop_capture
from database.connection import get_db
from detection.ml_engine import get_cyberpulse_ml_status
from models import (
    Alert,
    AuditLog,
    Incident,
    MonitoringSession,
    NormalizedEvent,
    TrafficFlow,
    get_or_create_settings,
)
from security.collector import run_live_collection_cycle
from security.remediation import is_windows_admin
from schemas import ModeSwitchRequest, MonitoringStartRequest

router = APIRouter()


@router.post("/api/monitoring/start", status_code=201)
@router.post("/api/sniffer/start", status_code=201)
def start_sniffer(payload: MonitoringStartRequest | None = None, db: Session = Depends(get_db)):
    current_status = get_capture_status()
    if current_status.get("running"):
        stop_capture()
        db.query(MonitoringSession).filter_by(status="Running").update(
            {"status": "Stopped", "end_time": datetime.now(timezone.utc)},
            synchronize_session=False,
        )
        db.commit()

    settings = get_or_create_settings(db)
    interface = payload.interface if payload else "default"
    if payload and payload.mode in ("live", "demo"):
        settings.operating_mode = payload.mode

    if not interface or interface.lower() in ("default", "auto", "any", "eth0", "wlan0"):
        actual_interface = None
        display_interface = "Default Adapter"
    elif interface.lower() in ("loopback", "lo", "127.0.0.1"):
        actual_interface = interface
        display_interface = "Localhost (Loopback)"
    else:
        actual_interface = interface
        display_interface = interface

    session = MonitoringSession(
        interface=display_interface,
        mode=settings.operating_mode or "live",
        status="Running",
        packets_captured=0,
        flows_analyzed=0,
        events_collected=0,
        incidents_created=0,
        attacks_detected=0,
    )
    db.add(session)
    db.commit()
    db.refresh(session)

    try:
        start_capture(actual_interface, session.id)
        # Also trigger an initial live Windows Event Log / process check if in live mode
        win_collection = None
        if (settings.operating_mode or "live") == "live":
            win_collection = run_live_collection_cycle(db)
    except Exception as exc:
        session.status = "Error"
        session.end_time = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=500, detail=str(exc))

    db.add(
        AuditLog(
            actor="operator",
            action="MONITORING_STARTED",
            entity_type="MonitoringSession",
            entity_id=session.id,
            mode=session.mode,
            details=f"Started monitoring on '{display_interface}' in {session.mode.upper()} mode",
        )
    )
    db.commit()

    return {
        "message": "CyberPulse monitoring active.",
        "session_id": session.id,
        "interface": display_interface,
        "mode": session.mode,
        "running": True,
        "capture_active": True,
        "live_collection": win_collection,
    }


@router.post("/api/monitoring/stop")
@router.post("/api/sniffer/stop")
def stop_sniffer(db: Session = Depends(get_db)):
    stop_capture()
    db.query(MonitoringSession).filter_by(status="Running").update(
        {"status": "Stopped", "end_time": datetime.now(timezone.utc)},
        synchronize_session=False,
    )
    db.add(
        AuditLog(
            actor="operator",
            action="MONITORING_STOPPED",
            entity_type="MonitoringSession",
            mode=get_or_create_settings(db).operating_mode or "live",
            details="Stopped monitoring session",
        )
    )
    db.commit()
    return {
        "message": "CyberPulse monitoring stopped.",
        "running": False,
        "capture_active": False,
        "session_id": None,
    }


@router.post("/api/collect/windows")
def trigger_windows_collection(db: Session = Depends(get_db)):
    result = run_live_collection_cycle(db)
    return {"status": "ok", **result}


@router.post("/api/mode")
def switch_operating_mode(payload: ModeSwitchRequest, db: Session = Depends(get_db)):
    mode = payload.mode.strip().lower()
    if mode not in ("live", "demo"):
        raise HTTPException(status_code=400, detail="Mode must be 'live' or 'demo'.")
    settings = get_or_create_settings(db)
    settings.operating_mode = mode
    db.add(
        AuditLog(
            actor="operator",
            action="MODE_SWITCHED",
            entity_type="SystemSettings",
            entity_id=1,
            mode="simulated" if mode == "demo" else "live",
            details=f"Switched operating mode to {mode.upper()}",
        )
    )
    db.commit()
    return {"operating_mode": mode, "settings": settings.to_dict()}


@router.get("/api/status")
@router.get("/api/monitoring/status")
def system_status(db: Session = Depends(get_db)):
    capture_status = get_capture_status()
    settings = get_or_create_settings(db)
    session = None

    if capture_status.get("session_id"):
        session = db.get(MonitoringSession, capture_status["session_id"])
    else:
        session = db.query(MonitoringSession).order_by(MonitoringSession.id.desc()).first()

    is_running = bool(capture_status.get("running"))
    live_packets = capture_status.get("live_packets", 0)

    if is_running:
        session_packets = max(live_packets, session.packets_captured if session else 0)
    elif session:
        session_packets = session.packets_captured or 0
    else:
        session_packets = 0

    total_system_packets = db.query(func.coalesce(func.sum(TrafficFlow.packet_count), 0)).scalar() or 0
    total_system_flows = db.query(func.count(TrafficFlow.id)).scalar() or 0
    total_events = db.query(func.count(NormalizedEvent.id)).scalar() or 0
    total_incidents = db.query(func.count(Incident.id)).scalar() or 0
    total_system_intrusions = db.query(func.count(Alert.id)).scalar() or 0

    model_info = get_cyberpulse_ml_status()

    return {
        "system_online": True,
        "running": is_running,
        "capture_active": is_running,
        "operating_mode": settings.operating_mode or "live",
        "windows_admin": is_windows_admin(),
        "model_online": bool(model_info.get("random_forest_loaded") and model_info.get("isolation_forest_loaded")),
        "session_id": session.id if session else None,
        "interface": session.interface if session else (capture_status.get("interface") or "Default Adapter"),
        "status": session.status if session else ("Running" if is_running else "Stopped"),
        "packets_captured": session_packets,
        "session_packets": session_packets,
        "total_packets": int(total_system_packets),
        "total_flows": total_system_flows,
        "total_events": total_events,
        "total_incidents": total_incidents,
        "flows_analyzed": session.flows_analyzed if session else total_system_flows,
        "attacks_detected": session.attacks_detected if session else total_system_intrusions,
        "error": capture_status.get("error"),
    }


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
