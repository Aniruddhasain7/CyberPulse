import base64
import ctypes
import ipaddress
import os
import subprocess
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from models import AuditLog, Incident, RemediationAction


# In-memory registry of active Safe Demo Test rules
_HARNESS_BLOCKED_RULES: dict[str, dict] = {}


def is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def validate_remediation_target(
    target_ip: str | None,
    target_port: int | None = None,
    allow_loopback_test_port: bool = False,
) -> tuple[bool, str]:
    """
    Validate firewall remediation target to prevent blocking critical host/system addresses.
    Allows RFC 5737 documentation/test nets (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    and valid non-critical unicast IPs.
    """
    if not target_ip:
        return False, "Missing target IP address."

    try:
        ip_obj = ipaddress.ip_address(str(target_ip).strip())
    except ValueError:
        return False, f"Invalid IP address format: {target_ip}"

    if ip_obj.is_unspecified or ip_obj.is_multicast:
        return False, f"Blocked target rejected (unspecified/multicast): {target_ip}"

    if ip_obj.is_loopback:
        if allow_loopback_test_port and target_port and int(target_port) >= 1024:
            return True, f"Validated controlled localhost test port {target_ip}:{target_port}"
        return False, "Loopback (127.0.0.1 / ::1) is protected from blanket firewall blocking."

    if ip_obj.is_link_local:
        return False, f"Link-local address {target_ip} is protected."

    test_nets = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]
    if any(ip_obj in net for net in test_nets):
        return True, f"Validated RFC 5737 safe test destination ({target_ip})."

    if str(ip_obj).endswith(".1") and ip_obj.is_private:
        return False, f"Suspected local gateway address ({target_ip}) protected from automated block."

    return True, f"Validated unicast target {target_ip}" + (f":{target_port}" if target_port else "")


def _encode_ps(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _run_powershell_firewall(ps_script: str, require_elevation: bool = True) -> tuple[int, str]:
    """
    Execute a Windows Defender Firewall PowerShell script.
    If not already elevated and require_elevation=True, requests official Windows UAC
    elevation only for this command via Start-Process -Verb RunAs.
    """
    encoded = _encode_ps(ps_script)
    if not require_elevation or is_windows_admin():
        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            timeout=15,
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        return res.returncode, out

    wrapper = (
        f"$p = Start-Process -FilePath 'powershell.exe' "
        f"-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded}' "
        f"-Verb RunAs -Wait -PassThru -WindowStyle Hidden; "
        f"exit $p.ExitCode"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapper],
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        if res.returncode != 0 and ("canceled" in out.lower() or "cancelled" in out.lower() or "1223" in out):
            return 1223, "Windows UAC prompt was cancelled by the user."
        return res.returncode, out
    except subprocess.TimeoutExpired:
        return 1, "Timed out waiting for Windows UAC / firewall command."
    except Exception as exc:
        return 1, f"Elevation launch error: {exc}"


def check_windows_firewall_rule_exists(rule_name: str) -> tuple[bool, str]:
    if not rule_name:
        return False, "No rule name specified."

    if rule_name in _HARNESS_BLOCKED_RULES:
        return True, f"Safe Demo Test rule '{rule_name}' is ACTIVE."

    if os.name != "nt":
        return False, "Windows Defender Firewall not present on non-Windows host."

    safe_name = rule_name.replace("'", "''")
    ps_check = (
        f"$r = Get-NetFirewallRule -DisplayName '{safe_name}' -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.Enabled -eq 'True' }}; "
        f"if ($r) {{ $r.DisplayName }}"
    )
    try:
        code, out = _run_powershell_firewall(ps_check, require_elevation=False)
        exists = code == 0 and rule_name.lower() in out.lower()
        return exists, (out or ("Rule active" if exists else "Rule not found"))
    except Exception as exc:
        return False, f"Firewall rule query error: {exc}"


def is_target_blocked_in_harness(target_ip: str | None, target_port: int | None = None) -> bool:
    for rule in _HARNESS_BLOCKED_RULES.values():
        if rule.get("target_ip") == target_ip:
            if rule.get("target_port") is None or target_port is None or int(rule.get("target_port")) == int(target_port):
                return True
    return False


def approve_remediation(
    db: Session,
    action_id: int,
    approved: bool = True,
    actor: str = "analyst",
    notes: str | None = None,
) -> RemediationAction:
    action = db.get(RemediationAction, action_id)
    if not action:
        raise ValueError("Remediation action not found.")

    action.approval_status = "Approved" if approved else "Rejected"
    action.approved_by = actor
    action.approved_at = datetime.now(timezone.utc)
    if notes:
        action.validation_notes = f"{action.validation_notes or ''} | {notes}".strip(" |")

    incident = db.get(Incident, action.incident_id)
    if incident:
        incident.status = "Approved" if approved else "Investigating"

    db.add(
        AuditLog(
            actor=actor,
            action="REMEDIATION_APPROVED" if approved else "REMEDIATION_REJECTED",
            entity_type="RemediationAction",
            entity_id=action.id,
            mode=action.mode,
            details=f"{action.action_type} on {action.target_ip} -> {action.approval_status}",
            metadata_json={"incident_id": action.incident_id, "notes": notes},
        )
    )
    db.commit()
    db.refresh(action)
    return action


def execute_remediation(
    db: Session,
    action_id: int,
    use_test_harness: bool = False,
    actor: str = "analyst",
) -> RemediationAction:
    action = db.get(RemediationAction, action_id)
    if not action:
        raise ValueError("Remediation action not found.")

    if action.requires_approval and action.approval_status != "Approved":
        raise PermissionError("Action requires explicit operator approval before execution.")

    valid, val_note = validate_remediation_target(
        action.target_ip,
        action.target_port,
        allow_loopback_test_port=use_test_harness,
    )
    action.target_validated = valid
    action.validation_notes = val_note
    if not valid:
        action.execution_status = "Failed"
        action.execution_output = f"Target validation failed: {val_note}"
        db.commit()
        raise ValueError(val_note)

    rule_name = action.rule_name or f"CyberPulse_Block_{action.id}"
    action.rule_name = rule_name
    proto = (action.protocol or "TCP").upper()
    if proto not in ("TCP", "UDP", "Any"):
        proto = "TCP"
    direction = "Inbound" if action.direction == "in" else "Outbound"

    safe_name = rule_name.replace("'", "''")
    safe_ip = str(action.target_ip).replace("'", "''")
    port_arg = f" -RemotePort {int(action.target_port)}" if (action.target_port and proto in ("TCP", "UDP")) else ""
    ps_cmd = (
        f"Remove-NetFirewallRule -DisplayName '{safe_name}' -ErrorAction SilentlyContinue; "
        f"New-NetFirewallRule -DisplayName '{safe_name}' -Name '{safe_name}' "
        f"-Direction {direction} -Action Block -RemoteAddress '{safe_ip}' "
        f"-Protocol {proto}{port_arg} -Enabled True -Profile Any | Out-Null"
    )

    action.command_executed = ps_cmd
    action.executed_at = datetime.now(timezone.utc)

    if use_test_harness:
        _HARNESS_BLOCKED_RULES[rule_name] = {
            "target_ip": action.target_ip,
            "target_port": action.target_port,
            "protocol": proto,
            "direction": direction,
            "applied_at": action.executed_at.isoformat(),
        }
        action.execution_status = "Executed (Safe Demo Test)"
        action.rule_verified_active = True
        action.execution_output = (
            f"[Safe Demo Test] Applied reversible test containment rule '{rule_name}' "
            f"for {action.target_ip}{f':{action.target_port}' if action.target_port else ''}. "
            "Run Step 3 (Verify It Worked) to confirm traffic drops."
        )
    else:
        if os.name != "nt":
            action.execution_status = "Failed"
            action.rule_verified_active = False
            action.execution_output = "Windows Defender Firewall requires Windows OS; use 'Safe Demo Test' instead."
        else:
            code, out = _run_powershell_firewall(ps_cmd, require_elevation=True)
            exists, check_out = check_windows_firewall_rule_exists(rule_name)
            if code == 0 and exists:
                action.execution_status = "Executed (Live Firewall)"
                action.rule_verified_active = True
                action.execution_output = (
                    f"Windows Defender Firewall rule '{rule_name}' is ACTIVE "
                    f"({direction} Block {action.target_ip}{f':{action.target_port}' if action.target_port else ''})."
                )
            elif code == 1223:
                action.execution_status = "Failed"
                action.rule_verified_active = False
                action.execution_output = "Windows UAC prompt was cancelled; firewall rule was not applied. Click 'Safe Demo Test' or approve UAC to apply."
            else:
                action.execution_status = "Failed"
                action.rule_verified_active = False
                action.execution_output = f"Could not apply Windows Firewall rule (exit {code}): {out or check_out}"

    action.rollback_status = "Not Rolled Back"
    db.add(
        AuditLog(
            actor=actor,
            action="REMEDIATION_EXECUTED",
            entity_type="RemediationAction",
            entity_id=action.id,
            mode=action.mode,
            details=f"{action.execution_status} | rule={rule_name} | target={action.target_ip}",
            metadata_json={"rule_verified_active": action.rule_verified_active},
        )
    )
    db.commit()
    db.refresh(action)
    return action


def rollback_remediation(db: Session, action_id: int, actor: str = "analyst") -> RemediationAction:
    action = db.get(RemediationAction, action_id)
    if not action:
        raise ValueError("Remediation action not found.")

    rule_name = action.rule_name
    removed_notes = []

    if rule_name and rule_name in _HARNESS_BLOCKED_RULES:
        del _HARNESS_BLOCKED_RULES[rule_name]
        removed_notes.append(f"Removed Safe Demo Test rule '{rule_name}'.")

    if action.execution_status == "Executed (Live Firewall)" and rule_name and os.name == "nt":
        safe_name = rule_name.replace("'", "''")
        ps_del = f"Remove-NetFirewallRule -DisplayName '{safe_name}' -ErrorAction SilentlyContinue"
        code, out = _run_powershell_firewall(ps_del, require_elevation=True)
        exists_after, _ = check_windows_firewall_rule_exists(rule_name)
        if code == 0 and not exists_after:
            removed_notes.append(f"Removed Windows Defender Firewall rule '{rule_name}'.")
        else:
            removed_notes.append(f"Firewall removal exit={code}: {out}")

    action.rule_verified_active = False
    action.rollback_status = "Rolled Back"
    action.execution_status = "Rolled Back"
    action.rolled_back_at = datetime.now(timezone.utc)
    if removed_notes:
        action.execution_output = f"{action.execution_output or ''}\n[Undo Block] {' | '.join(removed_notes)}".strip()

    incident = db.get(Incident, action.incident_id)
    if incident and incident.status == "Contained":
        incident.status = "Investigating"

    db.add(
        AuditLog(
            actor=actor,
            action="REMEDIATION_ROLLED_BACK",
            entity_type="RemediationAction",
            entity_id=action.id,
            mode=action.mode,
            details=f"Rolled back rule '{rule_name}' for {action.target_ip}",
            metadata_json={"notes": removed_notes},
        )
    )
    db.commit()
    db.refresh(action)
    return action
