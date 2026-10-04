from flask import Blueprint, jsonify, request
from sqlalchemy import func

from database.connection import db
from models import (
    Alert,
    AttackType,
    TrafficFlow,
    get_or_create_settings,
)
from detection.engine import get_model_status

system_bp = Blueprint("system", __name__)

@system_bp.get("/api/statistics")
def get_statistics():
    total_flows = db.session.query(func.count(TrafficFlow.id)).scalar() or 0

    normal_flows = db.session.query(func.count(TrafficFlow.id)).filter(
        TrafficFlow.prediction.ilike("%benign%")
    ).scalar() or 0

    intrusions_detected = db.session.query(func.count(Alert.id)).scalar() or 0

    if total_flows > 0:
        detection_rate = round((intrusions_detected / total_flows) * 100, 2)
    else:
        detection_rate = 0.0

    attack_rows = (
        db.session.query(AttackType.name, func.count(Alert.id))
        .join(Alert, Alert.attack_type_id == AttackType.id)
        .group_by(AttackType.name)
        .order_by(func.count(Alert.id).desc())
        .limit(15)
        .all()
    )
    attack_distribution = [{"name": name, "count": count} for name, count in attack_rows]

    recent_flows = (
        TrafficFlow.query.order_by(TrafficFlow.timestamp.desc())
        .limit(25)
        .all()
    )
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

    return jsonify({
        "total_flows": total_flows,
        "normal_flows": normal_flows,
        "intrusions_detected": intrusions_detected,
        "detection_rate": detection_rate,
        "attack_distribution": attack_distribution,
        "timeline": timeline,
    }), 200

@system_bp.get("/api/model")
def get_model_info():
    model_info = get_model_status()
    return jsonify(model_info), 200

@system_bp.get("/api/settings")
@system_bp.get("/api/system/settings")
def get_settings():
    settings = get_or_create_settings()
    return jsonify({"settings": settings.to_dict()}), 200

@system_bp.put("/api/settings")
@system_bp.put("/api/system/settings")
def update_settings():
    settings = get_or_create_settings()
    data = request.get_json(silent=True) or {}

    if "confidenceThreshold" in data:
        try:
            settings.confidence_threshold = max(0.01, min(1.0, float(data["confidenceThreshold"])))
        except (ValueError, TypeError):
            pass
    if "captureInterface" in data:
        settings.capture_interface = str(data["captureInterface"])
    if "promiscuousMode" in data:
        settings.promiscuous_mode = bool(data["promiscuousMode"])
    if "flowIdleTimeout" in data:
        try:
            settings.flow_idle_timeout = max(1, min(300, int(data["flowIdleTimeout"])))
        except (ValueError, TypeError):
            pass

    db.session.add(settings)
    db.session.commit()
    db.session.refresh(settings)

    return jsonify({
        "message": "NIDS configuration saved.",
        "settings": settings.to_dict()
    }), 200

@system_bp.post("/api/settings/reset")
@system_bp.post("/api/system/settings/reset")
def reset_settings():
    settings = get_or_create_settings()
    settings.confidence_threshold = 0.80
    settings.capture_interface = "default"
    settings.promiscuous_mode = True
    settings.flow_idle_timeout = 5
    db.session.commit()

    return jsonify({
        "message": "NIDS configuration reset to defaults.",
        "settings": settings.to_dict()
    }), 200

