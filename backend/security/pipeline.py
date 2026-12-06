import socket
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from detection.ml_engine import analyze_event_ml
from models import Incident, NormalizedEvent
from security.correlator import correlate_and_score_event

LOCAL_HOSTNAME = socket.gethostname() or "localhost"


def _parse_ts(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str) and val.strip():
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _normalize_severity(val: Any) -> str:
    s = str(val or "Low").strip().lower()
    if s in ("critical", "crit", "5"):
        return "Critical"
    if s in ("high", "error", "4"):
        return "High"
    if s in ("medium", "med", "warning", "warn", "3"):
        return "Medium"
    if s in ("none", "benign", "info", "information", "0", "1"):
        return "Low"
    return "Low"


def normalize_event(raw_event: dict, mode: str = "live", scenario_name: str | None = None) -> dict:
    """
    Stage 2: Map source-specific fields (Windows Event Log, Scapy Network Flow,
    Process Monitor, or Security Testing Lab) into the common CyberPulse event schema.
    """
    norm_mode = "simulated" if str(mode).lower() in ("simulated", "demo", "test") else "live"
    data_label = "Simulated / test" if norm_mode == "simulated" else "Live / collected"

    source = str(raw_event.get("source") or "Network Flow").strip()
    host = str(raw_event.get("host") or LOCAL_HOSTNAME).strip()
    event_type = str(raw_event.get("event_type") or raw_event.get("prediction") or "Security Observation").strip()
    category = str(raw_event.get("category") or event_type).strip()
    severity = _normalize_severity(raw_event.get("severity"))

    ts = _parse_ts(raw_event.get("timestamp"))
    src_ip = raw_event.get("source_ip") or raw_event.get("src_ip")
    dst_ip = raw_event.get("destination_ip") or raw_event.get("dst_ip")

    src_port = raw_event.get("source_port") or raw_event.get("src_port")
    dst_port = raw_event.get("destination_port") or raw_event.get("dst_port")
    try:
        src_port = int(src_port) if src_port is not None else None
    except (ValueError, TypeError):
        src_port = None
    try:
        dst_port = int(dst_port) if dst_port is not None else None
    except (ValueError, TypeError):
        dst_port = None

    protocol = str(raw_event.get("protocol") or ("WINLOG" if "event log" in source.lower() else "HOST")).upper()
    process_name = raw_event.get("process_name")
    username = raw_event.get("username")
    event_code = str(raw_event.get("event_code")) if raw_event.get("event_code") is not None else None
    details = str(raw_event.get("details") or raw_event.get("message") or f"{event_type} observed on {host}").strip()

    ext_id = raw_event.get("external_event_id")
    if not ext_id:
        ext_id = f"{source[:6].upper()}-{int(ts.timestamp()*1000)}"

    return {
        "external_event_id": str(ext_id),
        "timestamp": ts,
        "host": host,
        "source": source,
        "event_type": event_type,
        "category": category,
        "severity": severity,
        "mode": norm_mode,
        "data_label": data_label,
        "scenario_name": scenario_name or raw_event.get("scenario_name"),
        "source_ip": str(src_ip) if src_ip else None,
        "destination_ip": str(dst_ip) if dst_ip else None,
        "source_port": src_port,
        "destination_port": dst_port,
        "protocol": protocol,
        "process_name": str(process_name) if process_name else None,
        "username": str(username) if username else None,
        "event_code": event_code,
        "details": details,
        "raw_data": raw_event,
    }


def process_raw_event(
    db: Session,
    raw_event: dict,
    mode: str = "live",
    scenario_name: str | None = None,
    traffic_flow_id: int | None = None,
) -> tuple[NormalizedEvent, Incident | None]:
    """
    Unified CyberPulse AI pipeline used identically by both Live Mode and Demo Simulator Mode:
    Raw Event -> Normalization -> ML Analysis (Isolation Forest + Random Forest + TreeSHAP) ->
    Database Persistence -> Correlation & Deduplication -> Incident Reconstruction ->
    Contextual Risk Scoring -> Response Recommendation.
    """
    norm = normalize_event(raw_event, mode=mode, scenario_name=scenario_name)
    ml_out = analyze_event_ml(norm)

    event_row = NormalizedEvent(
        external_event_id=norm["external_event_id"],
        timestamp=norm["timestamp"],
        host=norm["host"],
        source=norm["source"],
        event_type=norm["event_type"],
        category=norm["category"],
        severity=norm["severity"],
        mode=norm["mode"],
        data_label=norm["data_label"],
        scenario_name=norm["scenario_name"],
        source_ip=norm["source_ip"],
        destination_ip=norm["destination_ip"],
        source_port=norm["source_port"],
        destination_port=norm["destination_port"],
        protocol=norm["protocol"],
        process_name=norm["process_name"],
        username=norm["username"],
        event_code=norm["event_code"],
        details=norm["details"],
        raw_data_json=norm["raw_data"],
        features_json=ml_out["features"],
        anomaly_score=ml_out["anomaly_score"],
        is_anomaly=ml_out["is_anomaly"],
        ml_prediction=ml_out["ml_prediction"],
        ml_confidence=ml_out["ml_confidence"],
        shap_explanation_json=ml_out["shap_explanation"],
        traffic_flow_id=traffic_flow_id,
    )
    db.add(event_row)
    db.flush()

    incident = correlate_and_score_event(db, event_row)
    db.commit()
    db.refresh(event_row)
    if incident:
        db.refresh(incident)

    return event_row, incident
