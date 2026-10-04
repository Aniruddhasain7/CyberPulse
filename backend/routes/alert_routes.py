from flask import Blueprint, jsonify, request
from database.connection import db
from models import Alert

alert_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")

@alert_bp.get("")
def get_alerts():
    status = request.args.get("status")
    try:
        limit = int(request.args.get("limit", 100))
    except ValueError:
        limit = 100
    limit = max(1, min(limit, 500))

    query = Alert.query
    if status and status.upper() != "ALL":
        query = query.filter(Alert.status.ilike(status))

    total_count = query.count()
    alerts = query.order_by(Alert.timestamp.desc()).limit(limit).all()

    alert_list = [a.to_dict() for a in alerts]

    return jsonify({
        "count": len(alert_list),
        "total": total_count,
        "alerts": alert_list
    }), 200

@alert_bp.get("/<int:alert_id>")
def get_alert_detail(alert_id):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404

    data = alert.to_dict()
    if alert.traffic_flow:
        data["flow"] = alert.traffic_flow.to_dict(include_features=True)

    return jsonify(data), 200

@alert_bp.patch("/<int:alert_id>")
def update_alert(alert_id):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404

    data = request.get_json(silent=True) or {}
    status = data.get("status", "Resolved")

    allowed_statuses = {"New", "Acknowledged", "Unresolved", "Investigating", "Resolved", "False Positive"}
    if status not in allowed_statuses:
        status = "Acknowledged"

    alert.status = status
    db.session.commit()

    return jsonify({
        "message": f"Alert {alert.id} status updated to {status}.",
        "alert": alert.to_dict()
    }), 200

@alert_bp.patch("/<int:alert_id>/resolve")
def resolve_single_alert(alert_id):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404

    alert.status = "Acknowledged"
    db.session.commit()

    return jsonify({
        "message": f"Alert {alert.id} marked as Acknowledged.",
        "alert": alert.to_dict()
    }), 200

@alert_bp.post("/resolve-all")
def resolve_all_alerts():
    unresolved = Alert.query.filter(Alert.status.in_(["New", "Unresolved", "Investigating"])).all()
    count = len(unresolved)
    for a in unresolved:
        a.status = "Acknowledged"
    db.session.commit()

    return jsonify({
        "message": f"All {count} intrusion alerts have been acknowledged.",
        "resolved_count": count
    }), 200

@alert_bp.delete("/<int:alert_id>")
def delete_alert(alert_id):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404

    db.session.delete(alert)
    db.session.commit()

    return jsonify({"message": f"Alert {alert_id} deleted successfully."}), 200

@alert_bp.delete("")
def clear_all_alerts():
    try:
        count = Alert.query.delete(synchronize_session=False)
        db.session.commit()
        return jsonify({
            "message": f"Cleared all {count} alert(s) from database.",
            "cleared_count": count
        }), 200
    except Exception as exc:
        db.session.rollback()
        return jsonify({"error": f"Failed to clear alerts: {str(exc)}"}), 500

@alert_bp.delete("/resolved")
def clear_resolved_alerts():
    try:
        count = Alert.query.filter(Alert.status.in_(["Acknowledged", "Resolved", "False Positive"])).delete(synchronize_session=False)
        db.session.commit()
        return jsonify({
            "message": f"Cleared {count} acknowledged alert(s) from database.",
            "cleared_count": count
        }), 200
    except Exception as exc:
        db.session.rollback()
        return jsonify({"error": f"Failed to clear resolved alerts: {str(exc)}"}), 500
