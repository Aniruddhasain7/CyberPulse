from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship, Session

from database.connection import Base


def utcnow():
    return datetime.now(timezone.utc)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    start_time = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    end_time = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(20), nullable=False, default="Running")
    mode = Column(String(20), nullable=False, default="live")
    interface = Column(String(100), nullable=False, default="Default Adapter")
    packets_captured = Column(Integer, nullable=False, default=0)
    flows_analyzed = Column(Integer, nullable=False, default=0)
    events_collected = Column(Integer, nullable=False, default=0)
    incidents_created = Column(Integer, nullable=False, default=0)
    attacks_detected = Column(Integer, nullable=False, default=0)

    traffic_flows = relationship("TrafficFlow", back_populates="monitoring_session")


class AttackType(Base):
    __tablename__ = "attack_types"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False)

    alerts = relationship("Alert", back_populates="attack_type")


class TrafficFlow(Base):
    __tablename__ = "traffic_flows"

    id = Column(Integer, primary_key=True, autoincrement=True)
    monitoring_session_id = Column(
        Integer, ForeignKey("monitoring_sessions.id"), nullable=True
    )
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=False)
    duration = Column(Float, nullable=False, default=0.0)
    packet_count = Column(Integer, nullable=False, default=0)
    byte_count = Column(Integer, nullable=False, default=0)
    source_bytes = Column(Integer, nullable=False, default=0)
    destination_bytes = Column(Integer, nullable=False, default=0)
    packet_rate = Column(Float, nullable=False, default=0.0)
    byte_rate = Column(Float, nullable=False, default=0.0)
    prediction = Column(String(100), nullable=False)
    confidence = Column(Float, nullable=False, default=0.0)
    mode = Column(String(20), nullable=False, default="live")
    data_label = Column(String(30), nullable=False, default="Live / collected")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    fwd_packets = Column(Integer, nullable=True, default=0)
    bwd_packets = Column(Integer, nullable=True, default=0)
    fwd_bytes = Column(Integer, nullable=True, default=0)
    bwd_bytes = Column(Integer, nullable=True, default=0)
    syn_count = Column(Integer, nullable=True, default=0)
    ack_count = Column(Integer, nullable=True, default=0)
    fin_count = Column(Integer, nullable=True, default=0)
    rst_count = Column(Integer, nullable=True, default=0)
    psh_count = Column(Integer, nullable=True, default=0)
    urg_count = Column(Integer, nullable=True, default=0)
    cwe_count = Column(Integer, nullable=True, default=0)
    ece_count = Column(Integer, nullable=True, default=0)
    features_json = Column(JSON, nullable=True)

    monitoring_session = relationship("MonitoringSession", back_populates="traffic_flows")
    alert = relationship("Alert", back_populates="traffic_flow", uselist=False)

    def to_dict(self, include_features=False):
        is_normal = self.prediction.strip().lower() in ("benign", "normal", "normal traffic")
        avg_pkt_len = round((self.byte_count or 0) / max(self.packet_count or 1, 1), 2)

        result = {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "duration": round(float(self.duration or 0.0), 4),
            "flow_duration": round(float(self.duration or 0.0), 4),
            "packet_count": self.packet_count or 0,
            "byte_count": self.byte_count or 0,
            "source_bytes": self.source_bytes or 0,
            "destination_bytes": self.destination_bytes or 0,
            "fwd_packets": self.fwd_packets if self.fwd_packets is not None else (self.packet_count or 0),
            "bwd_packets": self.bwd_packets or 0,
            "fwd_bytes": self.fwd_bytes if self.fwd_bytes is not None else (self.source_bytes or 0),
            "bwd_bytes": self.bwd_bytes if self.bwd_bytes is not None else (self.destination_bytes or 0),
            "packet_rate": round(float(self.packet_rate or 0.0), 2),
            "byte_rate": round(float(self.byte_rate or 0.0), 2),
            "avg_packet_length": avg_pkt_len,
            "tcp_flags": {
                "syn": self.syn_count or 0,
                "ack": self.ack_count or 0,
                "fin": self.fin_count or 0,
                "rst": self.rst_count or 0,
                "psh": self.psh_count or 0,
                "urg": self.urg_count or 0,
                "cwe": self.cwe_count or 0,
                "ece": self.ece_count or 0,
            },
            "prediction": self.prediction,
            "confidence": round(float(self.confidence or 0.0), 4),
            "is_intrusion": not is_normal,
            "status": "Normal" if is_normal else "Intrusion",
            "mode": self.mode or "live",
            "data_label": self.data_label or "Live / collected",
        }
        if include_features:
            result["features"] = self.features_json or {}
        return result


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(200), nullable=False)
    correlation_key = Column(String(200), nullable=False, index=True)
    status = Column(String(40), nullable=False, default="Open", index=True)
    mode = Column(String(20), nullable=False, default="live", index=True)
    data_label = Column(String(30), nullable=False, default="Live / collected")
    scenario_name = Column(String(120), nullable=True)

    host = Column(String(120), nullable=False, default="localhost")
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    primary_category = Column(String(80), nullable=False, default="Anomaly")
    severity = Column(String(20), nullable=False, default="Medium")

    event_count = Column(Integer, nullable=False, default=1)
    deduplicated_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    anomaly_score = Column(Float, nullable=False, default=0.0)
    ml_prediction = Column(String(100), nullable=False, default="Suspicious")
    ml_confidence = Column(Float, nullable=False, default=0.0)
    shap_top_features_json = Column(JSON, nullable=True)
    progression_stages_json = Column(JSON, nullable=True)
    evidence_summary = Column(Text, nullable=True)

    risk_score = Column(Float, nullable=False, default=0.0)
    risk_band = Column(String(60), nullable=False, default="Monitor and log")
    risk_factors_json = Column(JSON, nullable=True)

    recommended_action = Column(String(120), nullable=True)
    recommendation_reason = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    events = relationship("NormalizedEvent", back_populates="incident", order_by="NormalizedEvent.timestamp.asc()")
    remediations = relationship("RemediationAction", back_populates="incident", order_by="RemediationAction.created_at.desc()")
    verifications = relationship("VerificationRecord", back_populates="incident", order_by="VerificationRecord.verified_at.desc()")

    def to_dict(self, include_details=False):
        data = {
            "id": self.id,
            "title": self.title,
            "correlation_key": self.correlation_key,
            "status": self.status,
            "mode": self.mode,
            "data_label": self.data_label,
            "scenario_name": self.scenario_name,
            "host": self.host,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "primary_category": self.primary_category,
            "severity": self.severity,
            "event_count": self.event_count,
            "deduplicated_count": self.deduplicated_count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "anomaly_score": round(float(self.anomaly_score or 0.0), 4),
            "ml_prediction": self.ml_prediction,
            "ml_confidence": round(float(self.ml_confidence or 0.0), 4),
            "shap_top_features": self.shap_top_features_json or [],
            "progression_stages": self.progression_stages_json or [],
            "evidence_summary": self.evidence_summary,
            "risk_score": round(float(self.risk_score or 0.0), 1),
            "risk_band": self.risk_band,
            "risk_factors": self.risk_factors_json or {},
            "recommended_action": self.recommended_action,
            "recommendation_reason": self.recommendation_reason,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
        if include_details:
            data["events"] = [e.to_dict(include_raw=True) for e in self.events]
            data["remediations"] = [r.to_dict() for r in self.remediations]
            data["verifications"] = [v.to_dict() for v in self.verifications]
        return data


class NormalizedEvent(Base):
    __tablename__ = "normalized_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    external_event_id = Column(String(120), nullable=True, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    host = Column(String(120), nullable=False, default="localhost")
    source = Column(String(80), nullable=False, index=True)
    event_type = Column(String(100), nullable=False, index=True)
    category = Column(String(80), nullable=False, default="Normal")
    severity = Column(String(20), nullable=False, default="Low")

    mode = Column(String(20), nullable=False, default="live", index=True)
    data_label = Column(String(30), nullable=False, default="Live / collected")
    scenario_name = Column(String(120), nullable=True)

    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    process_name = Column(String(160), nullable=True)
    username = Column(String(100), nullable=True)
    event_code = Column(String(40), nullable=True)
    details = Column(Text, nullable=True)

    raw_data_json = Column(JSON, nullable=True)
    features_json = Column(JSON, nullable=True)

    anomaly_score = Column(Float, nullable=False, default=0.0)
    is_anomaly = Column(Boolean, nullable=False, default=False)
    ml_prediction = Column(String(100), nullable=False, default="Benign")
    ml_confidence = Column(Float, nullable=False, default=0.0)
    shap_explanation_json = Column(JSON, nullable=True)

    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    traffic_flow_id = Column(Integer, ForeignKey("traffic_flows.id", ondelete="SET NULL"), nullable=True)
    dedup_count = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    incident = relationship("Incident", back_populates="events")

    def to_dict(self, include_raw=False):
        data = {
            "id": self.id,
            "external_event_id": self.external_event_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "host": self.host,
            "source": self.source,
            "event_type": self.event_type,
            "category": self.category,
            "severity": self.severity,
            "mode": self.mode,
            "data_label": self.data_label,
            "scenario_name": self.scenario_name,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "process_name": self.process_name,
            "username": self.username,
            "event_code": self.event_code,
            "details": self.details,
            "anomaly_score": round(float(self.anomaly_score or 0.0), 4),
            "is_anomaly": bool(self.is_anomaly),
            "ml_prediction": self.ml_prediction,
            "ml_confidence": round(float(self.ml_confidence or 0.0), 4),
            "shap_explanation": self.shap_explanation_json or [],
            "incident_id": self.incident_id,
            "traffic_flow_id": self.traffic_flow_id,
            "dedup_count": self.dedup_count,
        }
        if include_raw:
            data["raw_data"] = self.raw_data_json or {}
            data["features"] = self.features_json or {}
        return data


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    traffic_flow_id = Column(Integer, ForeignKey("traffic_flows.id"), nullable=True)
    attack_type_id = Column(Integer, ForeignKey("attack_types.id"), nullable=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    normalized_event_id = Column(Integer, ForeignKey("normalized_events.id", ondelete="SET NULL"), nullable=True)
    source_ip = Column(String(45), nullable=False)
    destination_ip = Column(String(45), nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False, default=0.0)
    risk_score = Column(Float, nullable=False, default=0.0)
    mode = Column(String(20), nullable=False, default="live")
    data_label = Column(String(30), nullable=False, default="Live / collected")
    description = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="Unresolved")
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    traffic_flow = relationship("TrafficFlow", back_populates="alert")
    attack_type = relationship("AttackType", back_populates="alerts")

    def to_dict(self):
        attack_title = self.attack_type.name if self.attack_type else "Network Threat Anomaly"
        flow_proto = (
            self.traffic_flow.protocol
            if self.traffic_flow and self.traffic_flow.protocol
            else "TCP"
        )
        return {
            "id": self.id,
            "flow_id": self.traffic_flow_id,
            "traffic_flow_id": self.traffic_flow_id,
            "incident_id": self.incident_id,
            "normalized_event_id": self.normalized_event_id,
            "attack_type": attack_title,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": flow_proto,
            "severity": self.severity,
            "confidence": round(float(self.confidence or 0.85), 4),
            "risk_score": round(float(self.risk_score or 0.0), 1),
            "mode": self.mode or "live",
            "data_label": self.data_label or "Live / collected",
            "description": self.description,
            "status": self.status,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class RemediationAction(Base):
    __tablename__ = "remediation_actions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    action_type = Column(String(60), nullable=False)
    target_ip = Column(String(60), nullable=True)
    target_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True, default="TCP")
    direction = Column(String(20), nullable=False, default="out")
    rule_name = Column(String(160), nullable=True)

    rationale = Column(Text, nullable=True)
    operational_impact = Column(Text, nullable=True)
    target_validated = Column(Boolean, nullable=False, default=False)
    validation_notes = Column(Text, nullable=True)

    requires_approval = Column(Boolean, nullable=False, default=True)
    approval_status = Column(String(30), nullable=False, default="Pending Approval")
    approved_by = Column(String(80), nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)

    execution_status = Column(String(40), nullable=False, default="Not Executed")
    executed_at = Column(DateTime(timezone=True), nullable=True)
    command_executed = Column(Text, nullable=True)
    execution_output = Column(Text, nullable=True)
    rule_verified_active = Column(Boolean, nullable=False, default=False)

    rollback_status = Column(String(30), nullable=False, default="Not Rolled Back")
    rolled_back_at = Column(DateTime(timezone=True), nullable=True)

    mode = Column(String(20), nullable=False, default="live")
    data_label = Column(String(30), nullable=False, default="Live / collected")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    incident = relationship("Incident", back_populates="remediations")
    verifications = relationship("VerificationRecord", back_populates="remediation_action")

    def to_dict(self):
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "action_type": self.action_type,
            "target_ip": self.target_ip,
            "target_port": self.target_port,
            "protocol": self.protocol,
            "direction": self.direction,
            "rule_name": self.rule_name,
            "rationale": self.rationale,
            "operational_impact": self.operational_impact,
            "target_validated": bool(self.target_validated),
            "validation_notes": self.validation_notes,
            "requires_approval": bool(self.requires_approval),
            "approval_status": self.approval_status,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "execution_status": self.execution_status,
            "executed_at": self.executed_at.isoformat() if self.executed_at else None,
            "command_executed": self.command_executed,
            "execution_output": self.execution_output,
            "rule_verified_active": bool(self.rule_verified_active),
            "rollback_status": self.rollback_status,
            "rolled_back_at": self.rolled_back_at.isoformat() if self.rolled_back_at else None,
            "mode": self.mode,
            "data_label": self.data_label,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class VerificationRecord(Base):
    __tablename__ = "verification_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    remediation_action_id = Column(Integer, ForeignKey("remediation_actions.id", ondelete="CASCADE"), nullable=False)

    target_ip = Column(String(60), nullable=True)
    target_port = Column(Integer, nullable=True)
    measurement_window_sec = Column(Integer, nullable=False, default=10)

    before_attempts = Column(Integer, nullable=False, default=0)
    before_blocked = Column(Integer, nullable=False, default=0)
    before_successful = Column(Integer, nullable=False, default=0)

    after_attempts = Column(Integer, nullable=False, default=0)
    after_blocked = Column(Integer, nullable=False, default=0)
    after_successful = Column(Integer, nullable=False, default=0)

    before_count = Column(Integer, nullable=False, default=0)
    after_count = Column(Integer, nullable=False, default=0)
    reduction_percent = Column(Float, nullable=False, default=0.0)

    rule_active_checked = Column(Boolean, nullable=False, default=False)
    outcome = Column(String(30), nullable=False, default="Inconclusive")
    criteria_met = Column(Boolean, nullable=False, default=False)
    notes = Column(Text, nullable=True)
    observations_json = Column(JSON, nullable=True)

    verified_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    mode = Column(String(20), nullable=False, default="live")
    data_label = Column(String(30), nullable=False, default="Live / collected")

    incident = relationship("Incident", back_populates="verifications")
    remediation_action = relationship("RemediationAction", back_populates="verifications")

    def to_dict(self):
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "remediation_action_id": self.remediation_action_id,
            "target_ip": self.target_ip,
            "target_port": self.target_port,
            "measurement_window_sec": self.measurement_window_sec,
            "before_attempts": self.before_attempts,
            "before_blocked": self.before_blocked,
            "before_successful": self.before_successful,
            "after_attempts": self.after_attempts,
            "after_blocked": self.after_blocked,
            "after_successful": self.after_successful,
            "before_count": self.before_count,
            "after_count": self.after_count,
            "reduction_percent": round(float(self.reduction_percent or 0.0), 2),
            "rule_active_checked": bool(self.rule_active_checked),
            "outcome": self.outcome,
            "criteria_met": bool(self.criteria_met),
            "notes": self.notes,
            "observations": self.observations_json or {},
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
            "mode": self.mode,
            "data_label": self.data_label,
        }


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    actor = Column(String(80), nullable=False, default="operator")
    action = Column(String(100), nullable=False, index=True)
    entity_type = Column(String(60), nullable=False)
    entity_id = Column(Integer, nullable=True)
    mode = Column(String(20), nullable=False, default="live")
    details = Column(Text, nullable=True)
    metadata_json = Column(JSON, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "actor": self.actor,
            "action": self.action,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "mode": self.mode,
            "details": self.details,
            "metadata": self.metadata_json or {},
        }


class SystemSettings(Base):
    __tablename__ = "system_settings"

    id = Column(Integer, primary_key=True)
    operating_mode = Column(String(20), nullable=False, default="live")
    capture_interface = Column(String(80), nullable=False, default="default")
    confidence_threshold = Column(Float, nullable=False, default=0.80)
    flow_idle_timeout = Column(Integer, nullable=False, default=5)
    promiscuous_mode = Column(Boolean, nullable=False, default=True)
    asset_criticality = Column(String(20), nullable=False, default="High")
    collect_windows_logs = Column(Boolean, nullable=False, default=True)
    collect_network_flows = Column(Boolean, nullable=False, default=True)
    collect_process_events = Column(Boolean, nullable=False, default=True)
    correlation_window_sec = Column(Integer, nullable=False, default=300)
    auto_recommend_remediation = Column(Boolean, nullable=False, default=True)
    verification_threshold_pct = Column(Float, nullable=False, default=60.0)
    popup_notifications_enabled = Column(Boolean, nullable=False, default=True)
    desktop_notifications_enabled = Column(Boolean, nullable=False, default=False)
    notification_min_risk_score = Column(Integer, nullable=False, default=0)
    popup_auto_dismiss_sec = Column(Integer, nullable=False, default=8)
    sound_alerts_enabled = Column(Boolean, nullable=False, default=False)

    def to_dict(self):
        return {
            "operatingMode": self.operating_mode or "live",
            "captureInterface": self.capture_interface,
            "confidenceThreshold": self.confidence_threshold,
            "flowIdleTimeout": self.flow_idle_timeout,
            "promiscuousMode": self.promiscuous_mode,
            "assetCriticality": self.asset_criticality or "High",
            "collectWindowsLogs": bool(self.collect_windows_logs),
            "collectNetworkFlows": bool(self.collect_network_flows),
            "collectProcessEvents": bool(self.collect_process_events),
            "correlationWindowSec": int(self.correlation_window_sec or 300),
            "autoRecommendRemediation": bool(self.auto_recommend_remediation),
            "verificationThresholdPct": float(self.verification_threshold_pct or 60.0),
            "popupNotificationsEnabled": True if self.popup_notifications_enabled is None else bool(self.popup_notifications_enabled),
            "desktopNotificationsEnabled": bool(self.desktop_notifications_enabled),
            "notificationMinRiskScore": int(self.notification_min_risk_score or 0),
            "popupAutoDismissSec": 8 if self.popup_auto_dismiss_sec is None else int(self.popup_auto_dismiss_sec),
            "soundAlertsEnabled": bool(self.sound_alerts_enabled),
        }


def get_or_create_settings(db: Session) -> SystemSettings:
    settings = db.get(SystemSettings, 1)
    if not settings:
        settings = SystemSettings(id=1)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


DEFAULT_ATTACK_TYPES = [
    {"name": "Benign", "severity": "None", "description": "Normal non-malicious network activity"},
    {"name": "DDoS", "severity": "Critical", "description": "Distributed denial of service traffic flood"},
    {"name": "DoS GoldenEye", "severity": "High", "description": "Application layer denial of service via HTTP Keep-Alive"},
    {"name": "DoS Hulk", "severity": "High", "description": "High-volume HTTP request flood"},
    {"name": "DoS Slowhttptest", "severity": "Medium", "description": "Slow HTTP POST / read header denial of service"},
    {"name": "DoS slowloris", "severity": "Medium", "description": "Slow HTTP headers resource exhaustion attack"},
    {"name": "PortScan", "severity": "Medium", "description": "Probing multiple ports to discover open network services"},
    {"name": "SSH-Patator", "severity": "High", "description": "Brute force authentication attack on SSH port 22"},
    {"name": "FTP-Patator", "severity": "High", "description": "Dictionary and password brute force attack on FTP port 21"},
    {"name": "Web Attack - Brute Force", "severity": "High", "description": "Automated credential stuffing against web endpoints"},
    {"name": "Web Attack - SQL Injection", "severity": "Critical", "description": "Malicious SQL query injection in payload or URI"},
    {"name": "Web Attack - XSS", "severity": "Medium", "description": "Cross-Site Scripting exploit attempting client execution"},
    {"name": "Bot", "severity": "Critical", "description": "Host communicating with Command & Control infrastructure"},
    {"name": "Infiltration", "severity": "High", "description": "Internal network traversal following initial compromise"},
    {"name": "Heartbleed", "severity": "Critical", "description": "OpenSSL TLS heartbeat buffer memory leak (CVE-2014-0160)"},
    {"name": "Brute Force / Auth Failure", "severity": "High", "description": "Repeated failed authentication attempts on local host"},
    {"name": "Suspicious Network C2", "severity": "Critical", "description": "Suspicious outbound command-and-control or beaconing traffic"},
    {"name": "Unusual Process Execution", "severity": "High", "description": "Anomalous process spawning or suspicious command arguments"},
    {"name": "Multi-Stage Intrusion", "severity": "Critical", "description": "Correlated multi-stage attack progression across host and network"},
]


def seed_default_attack_types(db: Session):
    try:
        existing = {a.name for a in db.query(AttackType).all()}
        added = False
        for item in DEFAULT_ATTACK_TYPES:
            if item["name"] not in existing:
                db.add(
                    AttackType(
                        name=item["name"],
                        severity=item["severity"],
                        description=item["description"],
                    )
                )
                added = True
        if added:
            db.commit()
    except Exception:
        db.rollback()
