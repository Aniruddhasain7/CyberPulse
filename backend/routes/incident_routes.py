import csv
import html
import io
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from database.connection import get_db
from detection.ml_engine import get_cyberpulse_ml_status
from models import (
    Alert,
    AuditLog,
    Incident,
    NormalizedEvent,
    RemediationAction,
    VerificationRecord,
)
from security.remediation import (
    approve_remediation,
    check_windows_firewall_rule_exists,
    execute_remediation,
    is_windows_admin,
    rollback_remediation,
)
from security.risk_engine import RISK_BANDS
from security.simulator import list_scenarios, run_demo_simulation
from security.verification import run_post_remediation_verification
from schemas import (
    DemoSimulatorRunRequest,
    IncidentStatusUpdateRequest,
    RemediationApproveRequest,
    RemediationExecuteRequest,
    VerificationRunRequest,
)

router = APIRouter(prefix="/api")


# -------------------- EVENTS --------------------
@router.get("/events")
def get_events(
    mode: str | None = None,
    source: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(NormalizedEvent)
    if mode and mode.lower() in ("live", "simulated"):
        query = query.filter(NormalizedEvent.mode == mode.lower())
    if source and source.upper() != "ALL":
        query = query.filter(NormalizedEvent.source.ilike(f"%{source}%"))
    if severity and severity.upper() != "ALL":
        query = query.filter(NormalizedEvent.severity.ilike(severity))

    total = query.count()
    events = query.order_by(NormalizedEvent.timestamp.desc(), NormalizedEvent.id.desc()).limit(limit).all()
    return {
        "count": len(events),
        "total": total,
        "events": [e.to_dict() for e in events],
    }


@router.get("/events/{event_id}")
def get_event_detail(event_id: int, db: Session = Depends(get_db)):
    ev = db.get(NormalizedEvent, event_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found.")
    return ev.to_dict(include_raw=True)


@router.delete("/events")
def clear_events(mode: str | None = None, db: Session = Depends(get_db)):
    if mode and mode.lower() in ("live", "simulated"):
        m = mode.lower()
        inc_ids = [i.id for i in db.query(Incident.id).filter(Incident.mode == m).all()]
        if inc_ids:
            db.query(VerificationRecord).filter(VerificationRecord.incident_id.in_(inc_ids)).delete(synchronize_session=False)
            db.query(RemediationAction).filter(RemediationAction.incident_id.in_(inc_ids)).delete(synchronize_session=False)
            db.query(Alert).filter(Alert.incident_id.in_(inc_ids)).delete(synchronize_session=False)
            db.query(Incident).filter(Incident.id.in_(inc_ids)).delete(synchronize_session=False)
        count = db.query(NormalizedEvent).filter(NormalizedEvent.mode == m).delete(synchronize_session=False)
        db.commit()
        return {"message": f"Cleared {count} {m} event(s) and related incidents.", "cleared_count": count}

    db.query(VerificationRecord).delete(synchronize_session=False)
    db.query(RemediationAction).delete(synchronize_session=False)
    db.query(Alert).delete(synchronize_session=False)
    db.query(Incident).delete(synchronize_session=False)
    count = db.query(NormalizedEvent).delete(synchronize_session=False)
    db.commit()
    return {"message": f"Cleared all {count} normalized event(s) and incidents.", "cleared_count": count}


# -------------------- INCIDENTS --------------------
@router.get("/incidents")
def get_incidents(
    mode: str | None = None,
    status: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if mode and mode.lower() in ("live", "simulated"):
        query = query.filter(Incident.mode == mode.lower())
    if status and status.upper() != "ALL":
        query = query.filter(Incident.status.ilike(status))

    total = query.count()
    incidents = query.order_by(Incident.risk_score.desc(), Incident.id.desc()).limit(limit).all()
    return {
        "count": len(incidents),
        "total": total,
        "incidents": [inc.to_dict(include_details=True) for inc in incidents],
    }


@router.get("/incidents/{incident_id}")
def get_incident_detail(incident_id: int, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return inc.to_dict(include_details=True)


@router.patch("/incidents/{incident_id}")
def update_incident_status(incident_id: int, payload: IncidentStatusUpdateRequest, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    inc.status = payload.status
    db.add(
        AuditLog(
            actor="analyst",
            action="INCIDENT_STATUS_UPDATED",
            entity_type="Incident",
            entity_id=inc.id,
            mode=inc.mode,
            details=f"Incident #{inc.id} status -> {payload.status}" + (f" ({payload.notes})" if payload.notes else ""),
        )
    )
    db.commit()
    db.refresh(inc)
    return inc.to_dict(include_details=True)


# -------------------- RISK POLICY --------------------
@router.get("/risk/policy")
def get_risk_policy():
    return {
        "formula_summary": "Total Risk Score (0-100) = Threat Severity (0-30) + AI Confidence & Anomaly (0-25) + Asset Criticality (0-20) + Historical Behavior (0-15) + Attack Progression (0-10)",
        "policy_note": "Risk score supports prioritization; it should not be the only trigger for a high-impact action. Response policy also considers action type, confidence, scope, permissions, and operational impact.",
        "bands": [
            {"range": f"{low}-{high}", "min": low, "max": high, "handling": label}
            for low, high, label in RISK_BANDS
        ],
        "ml_evaluation": get_cyberpulse_ml_status().get("evaluation", {}),
    }


# -------------------- REMEDIATION & VERIFICATION --------------------
@router.get("/remediations")
def list_remediations(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    items = db.query(RemediationAction).order_by(RemediationAction.id.desc()).limit(limit).all()
    return {
        "count": len(items),
        "windows_admin": is_windows_admin(),
        "remediations": [r.to_dict() for r in items],
    }


@router.post("/remediations/{action_id}/approve")
def api_approve_remediation(action_id: int, payload: RemediationApproveRequest, db: Session = Depends(get_db)):
    try:
        action = approve_remediation(db, action_id, approved=payload.approved, actor=payload.actor, notes=payload.notes)
        return {"message": f"Action #{action.id} {action.approval_status}", "remediation": action.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/remediations/{action_id}/execute")
def api_execute_remediation(action_id: int, payload: RemediationExecuteRequest, db: Session = Depends(get_db)):
    try:
        action = execute_remediation(
            db,
            action_id,
            use_test_harness=payload.use_test_harness,
            actor=payload.actor,
        )
        return {"message": f"Execution finished: {action.execution_status}", "remediation": action.to_dict()}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/remediations/{action_id}/rollback")
def api_rollback_remediation(action_id: int, db: Session = Depends(get_db)):
    try:
        action = rollback_remediation(db, action_id, actor="analyst")
        return {"message": f"Action #{action.id} rolled back.", "remediation": action.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/remediations/{action_id}/check-rule")
def api_check_firewall_rule(action_id: int, db: Session = Depends(get_db)):
    action = db.get(RemediationAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="Remediation action not found.")
    exists, output = check_windows_firewall_rule_exists(action.rule_name or "")
    action.rule_verified_active = bool(exists)
    db.commit()
    return {
        "action_id": action.id,
        "rule_name": action.rule_name,
        "rule_active": bool(exists),
        "details": output,
    }


@router.post("/incidents/{incident_id}/verify")
def api_verify_incident(incident_id: int, payload: VerificationRunRequest, db: Session = Depends(get_db)):
    try:
        rec = run_post_remediation_verification(
            db,
            incident_id=incident_id,
            remediation_action_id=payload.remediation_action_id,
            simulate_outcome=payload.simulate_outcome,
            measurement_window_sec=payload.measurement_window_sec,
        )
        inc = db.get(Incident, incident_id)
        return {
            "message": f"Verification outcome: {rec.outcome} ({rec.reduction_percent}% reduction)",
            "verification": rec.to_dict(),
            "incident": inc.to_dict(include_details=True) if inc else None,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/verifications")
def list_verifications(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.query(VerificationRecord).order_by(VerificationRecord.id.desc()).limit(limit).all()
    return {"count": len(rows), "verifications": [r.to_dict() for r in rows]}


# -------------------- DEMO SIMULATOR --------------------
@router.get("/simulator/scenarios")
def get_simulator_scenarios():
    return {"scenarios": list_scenarios()}


@router.post("/simulator/run")
def run_simulator(payload: DemoSimulatorRunRequest, db: Session = Depends(get_db)):
    try:
        return run_demo_simulation(
            db,
            scenario=payload.scenario,
            target_ip=payload.target_ip or "198.51.100.42",
            target_port=payload.target_port or 4444,
            event_count=payload.event_count,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# -------------------- AUDIT & REPORTS --------------------
@router.get("/audit-logs")
def get_audit_logs(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return {"count": len(logs), "logs": [l.to_dict() for l in logs]}


@router.get("/reports/summary")
def get_report_summary(mode: str | None = None, db: Session = Depends(get_db)):
    inc_q = db.query(Incident)
    rem_q = db.query(RemediationAction)
    ver_q = db.query(VerificationRecord)
    if mode and mode.lower() in ("live", "simulated"):
        m = mode.lower()
        inc_q = inc_q.filter(Incident.mode == m)
        rem_q = rem_q.filter(RemediationAction.mode == m)
        ver_q = ver_q.filter(VerificationRecord.mode == m)

    incidents = [i.to_dict(include_details=True) for i in inc_q.order_by(Incident.id.desc()).all()]
    remediations = [r.to_dict() for r in rem_q.order_by(RemediationAction.id.desc()).all()]
    verifications = [v.to_dict() for v in ver_q.order_by(VerificationRecord.id.desc()).all()]
    audit_logs = [a.to_dict() for a in db.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": "CyberPulse AI",
        "incidents_count": len(incidents),
        "contained_count": sum(1 for i in incidents if i["status"] == "Contained"),
        "escalated_count": sum(1 for i in incidents if i["status"] == "Escalated"),
        "remediations_count": len(remediations),
        "verifications_count": len(verifications),
        "incidents": incidents,
        "remediations": remediations,
        "verifications": verifications,
        "audit_logs": audit_logs,
        "ml_evaluation": get_cyberpulse_ml_status().get("evaluation", {}),
    }


@router.get("/reports/export")
def export_report(
    format: str = Query(default="json", pattern="^(json|csv|html)$"),
    mode: str | None = None,
    db: Session = Depends(get_db),
):
    summary = get_report_summary(mode=mode, db=db)

    if format == "json":
        return Response(
            content=json.dumps(summary, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="cyberpulse_report.json"'},
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Incident_ID", "Title", "Mode_Label", "Status", "Severity", "Risk_Score",
            "Risk_Band", "Source_IP", "Destination_IP", "Event_Count", "ML_Prediction",
            "Recommended_Action", "First_Seen", "Last_Seen",
        ])
        for inc in summary["incidents"]:
            writer.writerow([
                inc["id"], inc["title"], inc["data_label"], inc["status"], inc["severity"],
                inc["risk_score"], inc["risk_band"], inc["source_ip"], inc["destination_ip"],
                inc["event_count"], inc["ml_prediction"], inc["recommended_action"],
                inc["first_seen"], inc["last_seen"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="cyberpulse_report.csv"'},
        )

    # HTML standalone printable report
    rows_html = ""
    for inc in summary["incidents"]:
        rows_html += (
            f"<tr><td>#{inc['id']}</td><td>{html.escape(inc['title'])}</td>"
            f"<td>{html.escape(inc['data_label'])}</td><td>{html.escape(inc['status'])}</td>"
            f"<td>{inc['risk_score']} ({html.escape(inc['risk_band'])})</td>"
            f"<td>{html.escape(str(inc['source_ip'] or '-'))}</td>"
            f"<td>{html.escape(str(inc['recommended_action'] or '-'))}</td></tr>"
        )
    ver_html = ""
    for v in summary["verifications"]:
        ver_html += (
            f"<tr><td>#{v['id']}</td><td>Incident #{v['incident_id']}</td>"
            f"<td>{v['before_count']}</td><td>{v['after_count']}</td>"
            f"<td>{v['reduction_percent']}%</td><td>{html.escape(v['outcome'])}</td></tr>"
        )

    doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>CyberPulse AI Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#111}}h1,h2{{color:#0f172a}}
table{{border-collapse:collapse;width:100%;margin:16px 0}}th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}}
th{{background:#f1f5f9}}</style></head>
<body>
<h1>CyberPulse AI — Incident &amp; Verification Report</h1>
<p>Generated: {html.escape(summary['generated_at'])} | Incidents: {summary['incidents_count']} | Contained: {summary['contained_count']} | Escalated: {summary['escalated_count']}</p>
<h2>Correlated Incidents</h2>
<table><thead><tr><th>ID</th><th>Title</th><th>Data Label</th><th>Status</th><th>Risk Score</th><th>Source IP</th><th>Recommended Action</th></tr></thead>
<tbody>{rows_html or '<tr><td colspan="7">No incidents recorded.</td></tr>'}</tbody></table>
<h2>Post-Remediation Verifications</h2>
<table><thead><tr><th>ID</th><th>Incident</th><th>Before Count</th><th>After Count</th><th>Reduction (%)</th><th>Outcome</th></tr></thead>
<tbody>{ver_html or '<tr><td colspan="6">No verifications recorded.</td></tr>'}</tbody></table>
</body></html>"""
    return Response(
        content=doc,
        media_type="text/html",
        headers={"Content-Disposition": 'attachment; filename="cyberpulse_report.html"'},
    )
