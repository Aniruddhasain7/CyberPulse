from datetime import datetime, timezone
from database.connection import db

class MonitoringSession(db.Model):
    __tablename__ = "monitoring_sessions"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    start_time = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    end_time = db.Column(db.DateTime(timezone=True), nullable=True)
    status = db.Column(db.String(20), nullable=False, default="Running")
    interface = db.Column(db.String(100), nullable=False)
    packets_captured = db.Column(db.Integer, nullable=False, default=0)
    flows_analyzed = db.Column(db.Integer, nullable=False, default=0)
    attacks_detected = db.Column(db.Integer, nullable=False, default=0)

    traffic_flows = db.relationship("TrafficFlow", back_populates="monitoring_session")

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

class AttackType(db.Model):
    __tablename__ = "attack_types"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(100), nullable=False, unique=True)
    description = db.Column(db.Text, nullable=True)
    severity = db.Column(db.String(20), nullable=False)

    alerts = db.relationship("Alert", back_populates="attack_type")

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

class TrafficFlow(db.Model):
    __tablename__ = "traffic_flows"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    monitoring_session_id = db.Column(
        db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True
    )
    timestamp = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    destination_ip = db.Column(db.String(45), nullable=False, index=True)
    source_port = db.Column(db.Integer, nullable=True)
    destination_port = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(20), nullable=False)
    duration = db.Column(db.Float, nullable=False, default=0.0)
    packet_count = db.Column(db.Integer, nullable=False, default=0)
    byte_count = db.Column(db.Integer, nullable=False, default=0)
    source_bytes = db.Column(db.Integer, nullable=False, default=0)
    destination_bytes = db.Column(db.Integer, nullable=False, default=0)
    packet_rate = db.Column(db.Float, nullable=False, default=0.0)
    byte_rate = db.Column(db.Float, nullable=False, default=0.0)
    prediction = db.Column(db.String(100), nullable=False)
    confidence = db.Column(db.Float, nullable=False, default=0.0)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    fwd_packets = db.Column(db.Integer, nullable=True, default=0)
    bwd_packets = db.Column(db.Integer, nullable=True, default=0)
    fwd_bytes = db.Column(db.Integer, nullable=True, default=0)
    bwd_bytes = db.Column(db.Integer, nullable=True, default=0)
    syn_count = db.Column(db.Integer, nullable=True, default=0)
    ack_count = db.Column(db.Integer, nullable=True, default=0)
    fin_count = db.Column(db.Integer, nullable=True, default=0)
    rst_count = db.Column(db.Integer, nullable=True, default=0)
    psh_count = db.Column(db.Integer, nullable=True, default=0)
    features_json = db.Column(db.JSON, nullable=True)

    monitoring_session = db.relationship("MonitoringSession", back_populates="traffic_flows")
    alert = db.relationship("Alert", back_populates="traffic_flow", uselist=False)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def to_dict(self, include_features=False):
        is_normal = self.prediction.strip().lower() in ("benign", "normal", "normal traffic")
        avg_pkt_len = round(self.byte_count / max(self.packet_count, 1), 2)
        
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
            },
            "prediction": self.prediction,
            "confidence": round(float(self.confidence or 0.0), 4),
            "is_intrusion": not is_normal,
            "status": "Normal" if is_normal else "Intrusion",
        }

        if include_features:
            result["features"] = self.features_json or {}

        return result

class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    traffic_flow_id = db.Column(
        db.Integer, db.ForeignKey("traffic_flows.id"), nullable=True
    )
    attack_type_id = db.Column(
        db.Integer, db.ForeignKey("attack_types.id"), nullable=True
    )
    source_ip = db.Column(db.String(45), nullable=False)
    destination_ip = db.Column(db.String(45), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    confidence = db.Column(db.Float, nullable=False, default=0.0)
    description = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="Unresolved")
    timestamp = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    traffic_flow = db.relationship("TrafficFlow", back_populates="alert")
    attack_type = db.relationship("AttackType", back_populates="alerts")

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def to_dict(self):
        attack_title = (
            self.attack_type.name if self.attack_type else "Network Threat Anomaly"
        )
        flow_proto = self.traffic_flow.protocol if self.traffic_flow and self.traffic_flow.protocol else "TCP"
        return {
            "id": self.id,
            "flow_id": self.traffic_flow_id,
            "traffic_flow_id": self.traffic_flow_id,
            "attack_type": attack_title,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": flow_proto,
            "severity": self.severity,
            "confidence": round(float(self.confidence or 0.85), 4),
            "description": self.description,
            "status": self.status,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }

class SystemSettings(db.Model):
    __tablename__ = "system_settings"

    id = db.Column(db.Integer, primary_key=True)
    capture_interface = db.Column(db.String(50), nullable=False, default="default")
    confidence_threshold = db.Column(db.Float, nullable=False, default=0.80)
    flow_idle_timeout = db.Column(db.Integer, nullable=False, default=5)
    promiscuous_mode = db.Column(db.Boolean, nullable=False, default=True)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def to_dict(self):
        return {
            "captureInterface": self.capture_interface,
            "confidenceThreshold": self.confidence_threshold,
            "flowIdleTimeout": self.flow_idle_timeout,
            "promiscuousMode": self.promiscuous_mode,
        }

def get_or_create_settings():
    settings = db.session.get(SystemSettings, 1)
    if not settings:
        settings = SystemSettings(id=1)
        db.session.add(settings)
        db.session.commit()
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
]

def seed_default_attack_types():
    try:
        if AttackType.query.count() == 0:
            for item in DEFAULT_ATTACK_TYPES:
                db.session.add(AttackType(
                    name=item["name"],
                    severity=item["severity"],
                    description=item["description"],
                ))
            db.session.commit()
    except Exception:
        db.session.rollback()
