import os
import re
import socket
import subprocess
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from models import AuditLog, NormalizedEvent, get_or_create_settings
from security.pipeline import process_raw_event

try:
    import win32evtlog  # type: ignore
    HAS_WIN32EVTLOG = True
except Exception:
    HAS_WIN32EVTLOG = False


LOCAL_HOST = socket.gethostname() or "localhost"

SECURITY_EVENT_MAP = {
    4625: ("Failed Authentication (Logon Failure)", "Brute Force / Auth Failure", "High"),
    4624: ("Successful Logon", "Authentication", "Low"),
    4648: ("Logon With Explicit Credentials", "Authentication", "Medium"),
    4672: ("Special Privileges Assigned", "Privilege Activity", "Low"),
    4688: ("Process Creation", "Process Activity", "Low"),
    4720: ("User Account Created", "Account Management", "Medium"),
    4732: ("Member Added to Security-Enabled Local Group", "Privilege Escalation", "High"),
    7045: ("New Service Installed", "Service Persistence", "Medium"),
    1102: ("Audit Log Cleared", "Defense Evasion", "Critical"),
}


def _extract_ip_from_strings(strings: list[str] | None) -> str | None:
    if not strings:
        return None
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for item in strings:
        if not item:
            continue
        m = ip_re.search(str(item))
        if m:
            cand = m.group(0)
            if cand not in ("0.0.0.0", "127.0.0.1", "-"):
                return cand
    return None


def collect_windows_event_logs(
    db: Session,
    channels: list[str] | None = None,
    max_per_channel: int = 12,
) -> dict[str, Any]:
    """
    Stage 1: Collect authorized Windows Event Log records from the local Windows computer
    and feed new records into the unified CyberPulse pipeline (mode='live').
    Gracefully handles non-admin access restrictions on the Security log.
    """
    if os.name != "nt" or not HAS_WIN32EVTLOG:
        return {
            "collected": 0,
            "channel_status": {"info": "win32evtlog unavailable on this platform"},
            "events": [],
        }

    target_channels = channels or ["Security", "System", "Application"]
    channel_status: dict[str, str] = {}
    collected_events: list[dict] = []

    for ch in target_channels:
        hand = None
        try:
            hand = win32evtlog.OpenEventLog(None, ch)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            records = win32evtlog.ReadEventLog(hand, flags, 0)
            channel_status[ch] = "Accessible"
            count = 0
            for rec in records:
                if count >= max_per_channel:
                    break
                ev_id = int(rec.EventID & 0xFFFF)
                ext_id = f"WINLOG-{ch}-{rec.RecordNumber}"

                # Skip if already ingested
                exists = (
                    db.query(NormalizedEvent.id)
                    .filter(NormalizedEvent.external_event_id == ext_id)
                    .first()
                )
                if exists:
                    continue

                ev_type, cat, sev = SECURITY_EVENT_MAP.get(
                    ev_id,
                    (
                        f"Windows {ch} Event {ev_id}",
                        "System Telemetry" if ch == "System" else "Application Telemetry",
                        "Medium" if rec.EventType in (1, 2) else "Low",
                    ),
                )
                if rec.EventType == 1 and sev == "Low":  # EVENTLOG_ERROR_TYPE
                    sev = "Medium"

                strings = [str(s) for s in (rec.StringInserts or []) if s]
                src_ip = _extract_ip_from_strings(strings)
                ts = rec.TimeGenerated
                if isinstance(ts, datetime):
                    ts_iso = ts.replace(tzinfo=timezone.utc).isoformat() if ts.tzinfo is None else ts.isoformat()
                else:
                    ts_iso = datetime.now(timezone.utc).isoformat()

                raw_ev = {
                    "external_event_id": ext_id,
                    "timestamp": ts_iso,
                    "host": str(rec.ComputerName or LOCAL_HOST),
                    "source": f"Windows Event Log ({ch})",
                    "event_type": ev_type,
                    "category": cat,
                    "severity": sev,
                    "event_code": str(ev_id),
                    "source_ip": src_ip,
                    "protocol": "WINLOG",
                    "details": f"[{ch} EventID={ev_id}] {rec.SourceName}: " + (" | ".join(strings[:4])[:240] if strings else "Recorded Windows event"),
                    "failed_attempts": 5 if ev_id == 4625 else 0,
                    "record_number": int(rec.RecordNumber),
                    "provider": str(rec.SourceName),
                }

                ev_row, _ = process_raw_event(db, raw_ev, mode="live")
                collected_events.append(ev_row.to_dict())
                count += 1
        except Exception as exc:
            msg = str(exc)
            if "access is denied" in msg.lower() or "5" in msg:
                channel_status[ch] = "Permission Restricted (Run elevated for Security log)"
            else:
                channel_status[ch] = f"Unavailable: {msg[:90]}"
        finally:
            if hand is not None:
                try:
                    win32evtlog.CloseEventLog(hand)
                except Exception:
                    pass

    if collected_events:
        db.add(
            AuditLog(
                actor="collector",
                action="WINDOWS_EVENTS_COLLECTED",
                entity_type="NormalizedEvent",
                mode="live",
                details=f"Collected {len(collected_events)} live Windows Event Log records",
                metadata_json={"channels": channel_status},
            )
        )
        db.commit()

    return {
        "collected": len(collected_events),
        "channel_status": channel_status,
        "events": collected_events,
    }


def collect_local_process_snapshot(db: Session, limit: int = 8) -> dict[str, Any]:
    """Collect a snapshot of local running processes/sockets on Windows in Live Mode."""
    if os.name != "nt":
        return {"collected": 0, "events": []}

    collected = []
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", "Get-Process | Select-Object -First 10 Name,Id | ConvertTo-Json"],
            text=True,
            timeout=6,
        )
        import json
        procs = json.loads(out) if out.strip() else []
        if isinstance(procs, dict):
            procs = [procs]
        for proc in procs[:limit]:
            pname = str(proc.get("Name") or "unknown")
            pid = proc.get("Id")
            ext_id = f"PROC-{pid}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
            if db.query(NormalizedEvent.id).filter_by(external_event_id=ext_id).first():
                continue
            raw_ev = {
                "external_event_id": ext_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "host": LOCAL_HOST,
                "source": "Process Monitor",
                "event_type": "Process Observation",
                "category": "Process Activity",
                "severity": "Low",
                "process_name": pname,
                "protocol": "HOST",
                "details": f"Observed active local process '{pname}' (PID {pid})",
                "process_suspicion_score": 0.08,
            }
            ev_row, _ = process_raw_event(db, raw_ev, mode="live")
            collected.append(ev_row.to_dict())
    except Exception:
        pass

    return {"collected": len(collected), "events": collected}


def run_live_collection_cycle(db: Session) -> dict[str, Any]:
    settings = get_or_create_settings(db)
    results = {"windows_logs": None, "processes": None, "total_collected": 0}
    if settings.collect_windows_logs:
        win_res = collect_windows_event_logs(db)
        results["windows_logs"] = win_res
        results["total_collected"] += win_res["collected"]
    if settings.collect_process_events:
        proc_res = collect_local_process_snapshot(db, limit=4)
        results["processes"] = proc_res
        results["total_collected"] += proc_res["collected"]
    return results
