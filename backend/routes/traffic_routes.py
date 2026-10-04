from flask import Blueprint, jsonify, request
from database.connection import db
from models import TrafficFlow, Alert, MonitoringSession

traffic_bp = Blueprint("traffic", __name__)

@traffic_bp.get("/api/traffic")
@traffic_bp.get("/api/flows")
def get_traffic():
    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        limit = 100
    limit = max(1, min(limit, 500))

    status_filter = request.args.get("status")
    proto_filter = request.args.get("protocol")

    query = TrafficFlow.query

    if proto_filter:
        query = query.filter(TrafficFlow.protocol == proto_filter.upper())

    if status_filter:
        if status_filter.lower() == "normal":
            query = query.filter(TrafficFlow.prediction.ilike("%benign%"))
        elif status_filter.lower() in ("intrusion", "suspicious", "malicious"):
            query = query.filter(~TrafficFlow.prediction.ilike("%benign%"))

    total_count = query.count()
    flows = query.order_by(TrafficFlow.timestamp.desc()).limit(limit).all()

    flow_data = [f.to_dict() for f in flows]

    return jsonify({
        "count": len(flow_data),
        "total": total_count,
        "flows": flow_data,
        "traffic": flow_data,
    }), 200

@traffic_bp.get("/api/traffic/<int:flow_id>")
@traffic_bp.get("/api/flows/<int:flow_id>")
def get_flow_detail(flow_id):
    flow = db.session.get(TrafficFlow, flow_id)
    if not flow:
        return jsonify({"error": "Flow not found."}), 404

    return jsonify(flow.to_dict(include_features=True)), 200

@traffic_bp.delete("/api/traffic")
@traffic_bp.delete("/api/flows")
def clear_traffic():
    try:
        from capture.packet_capture import reset_capture_state

        reset_capture_state()
        Alert.query.delete(synchronize_session=False)
        count = TrafficFlow.query.delete(synchronize_session=False)
        MonitoringSession.query.delete(synchronize_session=False)
        db.session.commit()

        return jsonify({
            "message": f"Cleared {count} traffic flow record(s) and associated alerts.",
            "count": count
        }), 200
    except Exception as exc:
        db.session.rollback()
        return jsonify({"error": f"Failed to clear traffic: {str(exc)}"}), 500
