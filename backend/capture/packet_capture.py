import logging
import socket
import threading
import time
from datetime import datetime, timezone

logging.getLogger("scapy").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import sniff

from capture.flow_builder import FlowBuilder
from database.connection import SessionLocal
from models import (
    MonitoringSession,
    TrafficFlow,
    get_or_create_settings,
)
from security.pipeline import process_raw_event

_running = False
_capture_thread = None
_stop_event = threading.Event()
_current_session_id = None
_current_interface = None
_live_packet_count = 0
_last_error = None
LOCAL_HOST = socket.gethostname() or "localhost"


def _save_flow(session_id: int, flow: dict):
    db = SessionLocal()
    try:
        session = db.get(MonitoringSession, session_id)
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

        settings = get_or_create_settings(db)
        threshold = settings.confidence_threshold if settings else 0.80

        flags = flow.get("flags", {})
        pkt_rate = packet_count / max(duration, 0.000001)
        byte_rate = byte_count / max(duration, 0.000001)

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
            urg_count=flags.get("urg", 0),
            cwe_count=flags.get("cwe", 0),
            ece_count=flags.get("ece", 0),
            packet_rate=pkt_rate,
            byte_rate=byte_rate,
            prediction="Benign",
            confidence=0.95,
            mode="live",
            data_label="Live / collected",
            features_json={},
        )

        db.add(traffic)
        db.flush()

        # Feed into unified CyberPulse AI pipeline (Isolation Forest + Random Forest + TreeSHAP)
        raw_net_event = {
            "external_event_id": f"FLOW-{traffic.id}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "host": LOCAL_HOST,
            "source": "Network Flow (Scapy)",
            "event_type": "Network Connection",
            "category": "Network Activity",
            "severity": "Low",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": flow["source_port"],
            "destination_port": flow["destination_port"],
            "protocol": flow["protocol"],
            "packet_rate": pkt_rate,
            "byte_rate": byte_rate,
            "duration": duration,
            "syn_count": flags.get("syn", 0),
            "ack_count": flags.get("ack", 0),
            "flow_telemetry": {
                "destination_port": flow["destination_port"],
                "protocol": flow["protocol"],
                "duration": duration,
                "fwd_lengths": fwd_lens,
                "bwd_lengths": bwd_lens,
                "fwd_times": flow.get("fwd_times", []),
                "bwd_times": flow.get("bwd_times", []),
                "all_times": flow.get("all_times", []),
                "flags": flags,
                "fwd_psh": flow.get("fwd_psh", 0),
                "fwd_urg": flow.get("fwd_urg", 0),
                "fwd_header_len": flow.get("fwd_header_len", 0),
                "bwd_header_len": flow.get("bwd_header_len", 0),
                "init_fwd_win": flow.get("init_fwd_win", 0),
                "init_bwd_win": flow.get("init_bwd_win", 0),
                "act_data_pkt_fwd": flow.get("act_data_pkt_fwd", 0),
                "min_seg_size_forward": flow.get("min_seg_size_forward") or 20,
            },
            "details": f"{flow['protocol']} flow {src_ip}:{flow['source_port']} -> {dst_ip}:{flow['destination_port']} ({packet_count} pkts, {byte_count} bytes)",
        }
        ev_row, incident = process_raw_event(
            db,
            raw_net_event,
            mode="live",
            traffic_flow_id=traffic.id,
        )

        pred = ev_row.ml_prediction or "Benign"
        conf = float(ev_row.ml_confidence or 0.95)
        is_threat = (pred.strip().lower() not in ("benign", "normal")) and (
            conf >= threshold or ev_row.incident_id is not None
        )
        traffic.prediction = pred if is_threat else "Benign"
        traffic.confidence = conf
        traffic.features_json = ev_row.features_json or {}

        session.flows_analyzed = (session.flows_analyzed or 0) + 1
        session.packets_captured = (session.packets_captured or 0) + packet_count
        session.events_collected = (session.events_collected or 0) + 1
        if incident or is_threat:
            session.attacks_detected = (session.attacks_detected or 0) + 1
            if incident:
                session.incidents_created = (session.incidents_created or 0) + 1

        db.commit()
    except Exception as exc:
        db.rollback()
        print(f"[Capture] Error saving flow: {exc}")
    finally:
        db.close()


def _capture_worker(interface: str | None, session_id: int):
    global _running, _last_error

    db = SessionLocal()
    try:
        settings = get_or_create_settings(db)
        timeout = settings.flow_idle_timeout if settings else 5
        promisc = bool(settings.promiscuous_mode) if settings else True
    finally:
        db.close()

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
                _save_flow(session_id, flow)

        real_iface = None
        if interface:
            iface_clean = str(interface).strip().lower()
            if iface_clean in ("loopback", "lo", "127.0.0.1"):
                real_iface = r"\Device\NPF_Loopback"
            elif iface_clean not in ("default", "auto", "any", "eth0", "wlan0"):
                real_iface = interface

        print(f"[Capture] Sniffing live traffic on interface: {real_iface or 'Default NIC'}...")

        while not _stop_event.is_set():
            try:
                sniff(
                    iface=real_iface,
                    prn=process_packet,
                    store=False,
                    promisc=promisc,
                    timeout=0.25,
                    stop_filter=lambda packet: _stop_event.is_set(),
                )
            except Exception as sniff_err:
                _last_error = str(sniff_err)
                time.sleep(0.5)

        remaining_flows = flow_builder.flush_all()
        for flow in remaining_flows:
            _save_flow(session_id, flow)

        db = SessionLocal()
        try:
            session = db.get(MonitoringSession, session_id)
            if session:
                session.status = "Stopped"
                session.end_time = datetime.now(timezone.utc)
                db.commit()
        finally:
            db.close()

    except Exception as exc:
        _last_error = str(exc)
        db = SessionLocal()
        try:
            session = db.get(MonitoringSession, session_id)
            if session:
                session.status = "Error"
                session.end_time = datetime.now(timezone.utc)
                db.commit()
        finally:
            db.close()
    finally:
        _running = False


def start_capture(interface: str | None, session_id: int):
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
        args=(interface, session_id),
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
