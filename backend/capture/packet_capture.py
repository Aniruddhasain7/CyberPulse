import threading
import time
from datetime import datetime, timezone
import logging

logging.getLogger("scapy").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import sniff

from database.connection import db
from models import (
    Alert,
    AttackType,
    MonitoringSession,
    TrafficFlow,
    get_or_create_settings,
)
from detection.engine import (
    extract_features,
    extract_features_raw,
    predict,
    get_severity,
    is_benign,
)
from capture.flow_builder import FlowBuilder

_running = False
_capture_thread = None
_stop_event = threading.Event()
_current_session_id = None
_current_interface = None
_live_packet_count = 0
_last_error = None

def _get_or_create_attack_type(prediction, severity):
    attack_type = AttackType.query.filter_by(name=prediction).first()
    if attack_type:
        return attack_type

    attack_type = AttackType(
        name=prediction,
        description=f"Detected by CyberPulse AI-NIDS Engine: {prediction}",
        severity=severity,
    )
    db.session.add(attack_type)
    db.session.flush()
    return attack_type

def _save_flow(app, session_id, flow):
    try:
        with app.app_context():
            session = db.session.get(MonitoringSession, session_id)
            if session is None:
                return

            src_ip = flow["source_ip"]
            dst_ip = flow["destination_ip"]
            fwd_lens = flow.get("fwd_lengths", [])
            bwd_lens = flow.get("bwd_lengths", [])
            fwd_pkts = len(fwd_lens)
            bwd_pkts = len(bwd_lens)
            fwd_bytes = sum(fwd_lens)
            bwd_bytes = sum(bwd_lens)

            packet_count = fwd_pkts + bwd_pkts
            byte_count = fwd_bytes + bwd_bytes
            duration = max(flow["last_seen"] - flow["first_seen"], 0.0)

            settings = get_or_create_settings()
            threshold = settings.confidence_threshold if settings else 0.80

            feat_raw = extract_features_raw(flow)
            features_df = extract_features(flow)
            prediction, confidence = predict(features_df)
            severity = get_severity(prediction)

            is_normal = is_benign(prediction)
            is_threat = (not is_normal) and (confidence >= threshold)

            if not is_threat:
                prediction = "Benign"
                severity = "None"

            flags = flow.get("flags", {})

            traffic = TrafficFlow(
                monitoring_session_id=session_id,
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=flow["source_port"],
                destination_port=flow["destination_port"],
                protocol=flow["protocol"],
                duration=duration,
                packet_count=packet_count,
                byte_count=byte_count,
                source_bytes=fwd_bytes,
                destination_bytes=bwd_bytes,
                fwd_packets=fwd_pkts,
                bwd_packets=bwd_pkts,
                fwd_bytes=fwd_bytes,
                bwd_bytes=bwd_bytes,
                syn_count=flags.get("syn", 0),
                ack_count=flags.get("ack", 0),
                fin_count=flags.get("fin", 0),
                rst_count=flags.get("rst", 0),
                psh_count=flags.get("psh", 0),
                packet_rate=packet_count / max(duration, 0.000001),
                byte_rate=byte_count / max(duration, 0.000001),
                prediction=prediction,
                confidence=confidence,
                features_json=feat_raw,
            )

            db.session.add(traffic)
            db.session.flush()

            session.flows_analyzed = (session.flows_analyzed or 0) + 1
            session.packets_captured = (session.packets_captured or 0) + packet_count

            if is_threat:
                attack_type = _get_or_create_attack_type(prediction, severity)
                alert = Alert(
                    traffic_flow_id=traffic.id,
                    attack_type_id=attack_type.id,
                    source_ip=traffic.source_ip,
                    destination_ip=traffic.destination_ip,
                    severity=severity,
                    confidence=confidence,
                    description=(
                        f"{prediction} detected by AI classifier from {traffic.source_ip} to {traffic.destination_ip}."
                    ),
                    status="Unresolved",
                    timestamp=datetime.now(timezone.utc),
                )
                db.session.add(alert)
                session.attacks_detected = (session.attacks_detected or 0) + 1

            db.session.commit()
    except Exception as exc:
        db.session.rollback()
        app.logger.warning("Error saving flow to database: %s", exc)

def _capture_worker(app, interface, session_id):
    global _running, _last_error

    with app.app_context():
        settings = get_or_create_settings()
        timeout = settings.flow_idle_timeout if settings else 5

    flow_builder = FlowBuilder(idle_timeout=timeout)

    try:
        def process_packet(packet):
            global _live_packet_count
            if _stop_event.is_set():
                return

            _live_packet_count += 1
            completed_flows = flow_builder.add_packet(packet)
            for flow in completed_flows:
                if _stop_event.is_set():
                    break
                _save_flow(app, session_id, flow)

        real_iface = None
        if interface:
            iface_clean = str(interface).strip().lower()
            if iface_clean in ("loopback", "lo", "127.0.0.1"):
                real_iface = r"\Device\NPF_Loopback"
            elif iface_clean not in ("default", "auto", "any", "eth0", "wlan0"):
                real_iface = interface

        print(f"[NIDS Capture] Sniffing live traffic on interface: {real_iface or 'Default NIC'}...")

        while not _stop_event.is_set():
            try:
                sniff(
                    iface=real_iface,
                    prn=process_packet,
                    store=False,
                    timeout=0.25,
                    stop_filter=lambda packet: _stop_event.is_set(),
                )
            except Exception as sniff_err:
                _last_error = str(sniff_err)
                app.logger.warning("Scapy live sniff warning: %s", sniff_err)
                time.sleep(0.5)

        remaining_flows = flow_builder.flush_all()
        for flow in remaining_flows:
            _save_flow(app, session_id, flow)

        with app.app_context():
            session = db.session.get(MonitoringSession, session_id)
            if session:
                session.status = "Stopped"
                session.end_time = datetime.now(timezone.utc)
                db.session.commit()

    except Exception as exc:
        _last_error = str(exc)
        with app.app_context():
            session = db.session.get(MonitoringSession, session_id)
            if session:
                session.status = "Error"
                session.end_time = datetime.now(timezone.utc)
                db.session.commit()

        app.logger.exception("Packet capture worker encountered exception: %s", exc)

    finally:
        _running = False

def start_capture(app, interface, session_id):
    global _running, _capture_thread, _stop_event, _current_session_id, _current_interface, _live_packet_count, _last_error

    if _running or (_capture_thread and _capture_thread.is_alive()):
        stop_capture()

    _stop_event.clear()
    _running = True
    _current_session_id = session_id
    _current_interface = interface
    _live_packet_count = 0
    _last_error = None

    _capture_thread = threading.Thread(
        target=_capture_worker,
        args=(app, interface, session_id),
        daemon=True,
    )
    _capture_thread.start()

def stop_capture():
    global _running, _stop_event

    _stop_event.set()
    _running = False
    return True

def reset_capture_state():
    global _running, _capture_thread, _stop_event, _current_session_id, _current_interface, _live_packet_count, _last_error
    _stop_event.set()
    _running = False
    if _capture_thread and _capture_thread.is_alive():
        _capture_thread.join(timeout=0.3)
    _capture_thread = None
    _current_session_id = None
    _current_interface = None
    _live_packet_count = 0
    _last_error = None

def get_capture_status():
    return {
        "running": _running,
        "session_id": _current_session_id,
        "interface": _current_interface,
        "live_packets": _live_packet_count,
        "error": _last_error,
    }
