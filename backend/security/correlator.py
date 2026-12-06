from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from models import (
    Alert,
    AttackType,
    AuditLog,
    Incident,
    NormalizedEvent,
    RemediationAction,
    get_or_create_settings,
)
from security.remediation import validate_remediation_target
from security.risk_engine import calculate_contextual_risk, recommend_response


PROGRESSION_STAGE_MAP = [
    (("scan", "portscan", "recon", "probe"), "1. Reconnaissance / Probing"),
    (("auth", "brute", "patator", "login", "4625"), "2. Credential Access / Brute Force"),
    (("process", "powershell", "4688", "execution", "script", "web attack", "xss", "sql"), "3. Execution / Process Anomaly"),
    (("c2", "network", "bot", "ddos", "dos", "infiltration", "exfil"), "4. Suspicious Network / C2 Activity"),
]


def infer_progression_stage(event: NormalizedEvent) -> str:
    text = f"{event.event_type} {event.category} {event.ml_prediction} {event.event_code or ''}".lower()
    for keywords, stage_name in PROGRESSION_STAGE_MAP:
        if any(k in text for k in keywords):
            return stage_name
    return "2. Suspicious Activity Observed"


def _as_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _highest_severity(a: str, b: str) -> str:
    order = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    return a if order.get(a, 1) >= order.get(b, 1) else b


def _get_or_create_attack_type(db: Session, name: str, severity: str) -> AttackType:
    at = db.query(AttackType).filter_by(name=name).first()
    if at:
        return at
    at = AttackType(
        name=name,
        severity=severity,
        description=f"Detected by NetGuard AI Hybrid AI Engine: {name}",
    )
    db.add(at)
    db.flush()
    return at


def _severity_from_ml(prediction: str, fallback: str, is_anomaly: bool) -> str:
    lower = str(prediction or "").lower()
    if any(k in lower for k in ("c2", "ddos", "heartbleed", "bot", "sql injection", "multi-stage")):
        return "Critical"
    if any(k in lower for k in ("brute", "process", "dos", "infiltration", "patator")):
        return "High"
    if any(k in lower for k in ("portscan", "scan", "xss")):
        return "Medium"
    if is_anomaly:
        return _highest_severity(fallback, "Medium")
    return fallback


def correlate_and_score_event(db: Session, event: NormalizedEvent) -> Incident | None:
    """
    Stages 3, 5, 6, 7:
    Correlate & deduplicate suspicious/anomalous events into Incidents, reconstruct
    timeline & attack progression, compute 0-100 contextual risk score, and generate
    proportionate response recommendations.
    """
    is_benign_pred = str(event.ml_prediction or "").strip().lower() in ("benign", "normal", "normal traffic")
    is_suspicious = (not is_benign_pred) or event.is_anomaly or event.severity in ("Medium", "High", "Critical")

    if not is_suspicious:
        return None

    settings = get_or_create_settings(db)
    window_sec = int(settings.correlation_window_sec or 300)
    cutoff = (event.timestamp or datetime.now(timezone.utc)) - timedelta(seconds=window_sec)

    # Correlation key groups by scenario (if Testing Lab combined/named scenario) OR by actor/target IP & host
    if event.scenario_name and "combined" in event.scenario_name.lower():
        corr_key = f"{event.mode}:{event.host}:scenario:{event.scenario_name}"
    else:
        actor = event.source_ip or event.destination_ip or event.process_name or event.username or event.host
        corr_key = f"{event.mode}:{event.host}:{actor}"

    existing_incident = (
        db.query(Incident)
        .filter(
            Incident.correlation_key == corr_key,
            Incident.mode == event.mode,
            Incident.status.in_(["Open", "Investigating", "Remediation Pending", "Approved"]),
            Incident.last_seen >= cutoff,
        )
        .order_by(Incident.id.desc())
        .first()
    )

    stage_label = infer_progression_stage(event)
    effective_category = event.ml_prediction if not is_benign_pred else event.category
    effective_severity = _severity_from_ml(effective_category, event.severity, event.is_anomaly)

    if existing_incident:
        # Check deduplication against recent events in the same incident
        duplicate = (
            db.query(NormalizedEvent)
            .filter(
                NormalizedEvent.incident_id == existing_incident.id,
                NormalizedEvent.event_type == event.event_type,
                NormalizedEvent.source_ip == event.source_ip,
                NormalizedEvent.destination_ip == event.destination_ip,
                NormalizedEvent.destination_port == event.destination_port,
            )
            .order_by(NormalizedEvent.id.desc())
            .first()
        )
        if duplicate and event.event_type == duplicate.event_type and event.source == duplicate.source:
            existing_incident.deduplicated_count = (existing_incident.deduplicated_count or 0) + 1
            event.dedup_count = (duplicate.dedup_count or 1) + 1

        event.incident_id = existing_incident.id
        existing_incident.event_count = (existing_incident.event_count or 1) + 1
        existing_incident.last_seen = max(_as_utc(existing_incident.last_seen), _as_utc(event.timestamp))
        existing_incident.severity = _highest_severity(existing_incident.severity, effective_severity)
        existing_incident.anomaly_score = max(float(existing_incident.anomaly_score or 0.0), float(event.anomaly_score or 0.0))
        existing_incident.ml_confidence = max(float(existing_incident.ml_confidence or 0.0), float(event.ml_confidence or 0.0))

        if event.destination_ip and not existing_incident.destination_ip:
            existing_incident.destination_ip = event.destination_ip
        if event.source_ip and not existing_incident.source_ip:
            existing_incident.source_ip = event.source_ip

        stages = list(existing_incident.progression_stages_json or [])
        if stage_label not in stages:
            stages.append(stage_label)
            stages.sort()
        existing_incident.progression_stages_json = stages

        if len(stages) >= 2:
            existing_incident.primary_category = "Multi-Stage Intrusion"
            existing_incident.title = f"Multi-Stage Incident on {existing_incident.host} ({existing_incident.source_ip or 'Local Host'})"

        if event.shap_explanation_json:
            existing_incident.shap_top_features_json = event.shap_explanation_json

        incident = existing_incident
    else:
        stages = [stage_label]
        title = (
            f"{effective_category} on {event.host}"
            + (f" ({event.source_ip} -> {event.destination_ip})" if event.source_ip and event.destination_ip else "")
        )
        incident = Incident(
            title=title[:195],
            correlation_key=corr_key,
            status="Open",
            mode=event.mode,
            data_label=event.data_label,
            scenario_name=event.scenario_name,
            host=event.host,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            primary_category=effective_category,
            severity=effective_severity,
            event_count=1,
            deduplicated_count=0,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
            anomaly_score=event.anomaly_score,
            ml_prediction=effective_category,
            ml_confidence=event.ml_confidence,
            shap_top_features_json=event.shap_explanation_json or [],
            progression_stages_json=stages,
            evidence_summary=event.details,
        )
        db.add(incident)
        db.flush()
        event.incident_id = incident.id

    # Stage 6: Contextual Risk Scoring
    prior_count = (
        db.query(Incident)
        .filter(
            Incident.id != incident.id,
            Incident.host == incident.host,
            Incident.source_ip == incident.source_ip if incident.source_ip else True,
        )
        .count()
    )

    risk_result = calculate_contextual_risk(
        severity=incident.severity,
        ml_confidence=incident.ml_confidence,
        anomaly_score=incident.anomaly_score,
        asset_criticality=settings.asset_criticality or "High",
        prior_incident_count=prior_count,
        event_count=incident.event_count,
        progression_stages=incident.progression_stages_json or [],
    )
    incident.risk_score = risk_result["risk_score"]
    incident.risk_band = risk_result["risk_band"]
    incident.risk_factors_json = risk_result["factors"]
    incident.evidence_summary = (
        f"{incident.event_count} correlated event(s) ({incident.deduplicated_count} deduplicated) across "
        f"{len(incident.progression_stages_json or [])} stage(s). Latest: {event.details}"
    )

    # Stage 7: Response Recommendation
    rec = recommend_response(
        risk_score=incident.risk_score,
        category=incident.primary_category,
        ml_confidence=incident.ml_confidence,
        source_ip=incident.source_ip,
        destination_ip=incident.destination_ip,
        destination_port=event.destination_port,
        protocol=event.protocol,
    )
    incident.recommended_action = rec["action_type"]
    incident.recommendation_reason = rec["reason"]

    # Create pending RemediationAction proposal if recommended and not already created
    if settings.auto_recommend_remediation and rec["action_type"] == "firewall_block" and rec["target_ip"]:
        existing_rem = (
            db.query(RemediationAction)
            .filter(
                RemediationAction.incident_id == incident.id,
                RemediationAction.action_type == "firewall_block",
            )
            .first()
        )
        if not existing_rem:
            valid, val_note = validate_remediation_target(rec["target_ip"], rec["target_port"])
            rule_name = f"NetGuardAI_Block_{incident.id}_{rec['target_ip'].replace('.', '_').replace(':', '_')}"
            rem = RemediationAction(
                incident_id=incident.id,
                action_type="firewall_block",
                target_ip=rec["target_ip"],
                target_port=rec["target_port"],
                protocol=rec["protocol"] if rec["protocol"] in ("TCP", "UDP") else "TCP",
                direction=rec["direction"],
                rule_name=rule_name,
                rationale=rec["reason"],
                operational_impact=rec["operational_impact"],
                target_validated=valid,
                validation_notes=val_note,
                requires_approval=True,
                approval_status="Pending Approval",
                execution_status="Not Executed",
                mode=incident.mode,
                data_label=incident.data_label,
            )
            db.add(rem)
            incident.status = "Remediation Pending"

    # Link Alert record for unified alerts feed
    existing_alert = db.query(Alert).filter(Alert.incident_id == incident.id).first()
    if not existing_alert:
        attack_type = _get_or_create_attack_type(db, incident.primary_category, incident.severity)
        alert = Alert(
            traffic_flow_id=event.traffic_flow_id,
            attack_type_id=attack_type.id,
            incident_id=incident.id,
            normalized_event_id=event.id,
            source_ip=incident.source_ip or "127.0.0.1",
            destination_ip=incident.destination_ip or "localhost",
            severity=incident.severity,
            confidence=incident.ml_confidence,
            risk_score=incident.risk_score,
            mode=incident.mode,
            data_label=incident.data_label,
            description=incident.evidence_summary,
            status="Unresolved",
        )
        db.add(alert)
    else:
        existing_alert.severity = incident.severity
        existing_alert.confidence = incident.ml_confidence
        existing_alert.risk_score = incident.risk_score
        existing_alert.description = incident.evidence_summary

    db.add(
        AuditLog(
            actor="pipeline",
            action="INCIDENT_CORRELATED",
            entity_type="Incident",
            entity_id=incident.id,
            mode=incident.mode,
            details=f"{incident.title} | Risk {incident.risk_score}/100 ({incident.risk_band})",
            metadata_json={"event_id": event.id, "risk_score": incident.risk_score},
        )
    )

    return incident
