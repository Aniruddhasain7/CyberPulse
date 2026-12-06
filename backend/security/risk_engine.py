from typing import Any


SEVERITY_SCORES = {
    "Critical": 29.0,
    "High": 22.0,
    "Medium": 15.0,
    "Low": 7.0,
    "None": 0.0,
}

ASSET_CRITICALITY_SCORES = {
    "Critical": 20.0,
    "High": 15.0,
    "Medium": 10.0,
    "Low": 5.0,
}

RISK_BANDS = [
    (0, 29, "Monitor and log"),
    (30, 59, "Alert and increase monitoring"),
    (60, 79, "Restrict or rate-limit where appropriate"),
    (80, 89, "Temporary containment with authorization"),
    (90, 100, "Critical containment subject to approval and escalation policy"),
]


def get_risk_band(score: float) -> str:
    s = max(0.0, min(100.0, float(score)))
    for low, high, label in RISK_BANDS:
        if low <= s <= high:
            return label
    if s > 89:
        return RISK_BANDS[-1][2]
    return RISK_BANDS[0][2]


def calculate_contextual_risk(
    severity: str,
    ml_confidence: float,
    anomaly_score: float,
    asset_criticality: str = "High",
    prior_incident_count: int = 0,
    event_count: int = 1,
    progression_stages: list[str] | None = None,
) -> dict[str, Any]:
    """
    Stage 6: Documented 0-100 Contextual Risk Scoring Engine.

    Factor weights (sum = 100):
    1. Threat Severity (0-30): Critical=29, High=22, Medium=15, Low=7, None=0
    2. AI Confidence & Anomaly Score (0-25): (ml_confidence * 14) + (anomaly_score * 11)
    3. Asset Criticality (0-20): Critical=20, High=15, Medium=10, Low=5
    4. Historical Behavior (0-15): min(15, prior_incidents * 4 + min(max(event_count - 1, 0), 5) * 1.4)
    5. Attack Progression (0-10): 1 stage=2, 2 stages=5, 3 stages=8, 4+ stages=10
    """
    sev_pts = SEVERITY_SCORES.get(severity, 12.0)
    ai_pts = round(min(25.0, max(0.0, float(ml_confidence) * 14.0 + float(anomaly_score) * 11.0)), 2)
    asset_pts = ASSET_CRITICALITY_SCORES.get(str(asset_criticality).capitalize(), 15.0)
    hist_pts = round(min(15.0, (prior_incident_count * 4.0) + min(max(event_count - 1, 0), 5) * 1.4), 2)

    stages_n = len(progression_stages or [])
    if stages_n >= 4:
        prog_pts = 10.0
    elif stages_n == 3:
        prog_pts = 8.0
    elif stages_n == 2:
        prog_pts = 5.0
    elif stages_n == 1:
        prog_pts = 2.0
    else:
        prog_pts = 0.0

    total = round(min(100.0, max(0.0, sev_pts + ai_pts + asset_pts + hist_pts + prog_pts)), 1)
    band = get_risk_band(total)

    return {
        "risk_score": total,
        "risk_band": band,
        "factors": {
            "threat_severity": {"score": sev_pts, "max": 30, "label": severity},
            "ai_confidence_and_anomaly": {
                "score": ai_pts,
                "max": 25,
                "ml_confidence": round(float(ml_confidence), 4),
                "anomaly_score": round(float(anomaly_score), 4),
            },
            "asset_criticality": {
                "score": asset_pts,
                "max": 20,
                "tier": str(asset_criticality).capitalize(),
            },
            "historical_behavior": {
                "score": hist_pts,
                "max": 15,
                "prior_incidents": prior_incident_count,
                "correlated_events": event_count,
            },
            "attack_progression": {
                "score": prog_pts,
                "max": 10,
                "stages_observed": stages_n,
            },
        },
    }


def recommend_response(
    risk_score: float,
    category: str,
    ml_confidence: float,
    source_ip: str | None,
    destination_ip: str | None,
    destination_port: int | None,
    protocol: str | None = "TCP",
) -> dict[str, Any]:
    """
    Stage 7: Proportionate response recommendation considering risk score, action type,
    confidence, target scope, permissions, and operational impact.
    """
    cat_lower = str(category or "").lower()
    has_network_target = bool(destination_ip or source_ip)
    if "process" in cat_lower:
        target_ip = destination_ip if (destination_ip and destination_ip != source_ip) else None
    elif "c2" in cat_lower or "outbound" in cat_lower or "network" in cat_lower:
        target_ip = destination_ip or source_ip
    else:
        target_ip = source_ip or destination_ip

    if risk_score >= 60 and has_network_target and target_ip and ml_confidence >= 0.50:
        if "brute" in cat_lower or "auth" in cat_lower or "patator" in cat_lower:
            direction = "in"
            action_type = "firewall_block"
            impact = "Low-Moderate: Temporarily blocks inbound authentication attempts from source IP; reversible via rollback."
            reason = (
                f"Risk score {risk_score}/100 with repeated authentication failures from {target_ip} "
                f"and ML confidence {round(ml_confidence*100)}%. Temporary inbound firewall restriction recommended pending approval."
            )
        elif any(k in cat_lower for k in ("c2", "network", "ddos", "dos", "bot", "scan", "infiltration", "web attack", "xss")):
            direction = "out" if destination_ip == target_ip else "in"
            action_type = "firewall_block"
            impact = "Moderate: Blocks traffic to/from the flagged remote endpoint using a uniquely named Windows Defender Firewall rule; fully reversible."
            reason = (
                f"Risk score {risk_score}/100 with suspicious network communication involving {target_ip}"
                f"{f':{destination_port}' if destination_port else ''} ({round(ml_confidence*100)}% confidence). "
                "Recommend temporary firewall block and post-action verification."
            )
        else:
            direction = "out"
            action_type = "firewall_block" if destination_ip else "process_review"
            impact = "Moderate: Requires operator approval before applying temporary containment control."
            reason = (
                f"Elevated risk score {risk_score}/100 ({category}) supported by multi-signal evidence. "
                "Targeted containment recommended with human authorization."
            )
    elif risk_score >= 30:
        direction = "out"
        action_type = "monitor_only" if not ("process" in cat_lower) else "process_review"
        impact = "Minimal: Non-disruptive increased monitoring and analyst investigation."
        reason = (
            f"Risk score {risk_score}/100 falls in the '{get_risk_band(risk_score)}' band. "
            "Continue observation and review process/event evidence before applying blocking controls."
        )
    else:
        direction = "out"
        action_type = "monitor_only"
        impact = "None: Passive logging only."
        reason = f"Low contextual risk ({risk_score}/100). Monitor and log without disruption."

    return {
        "action_type": action_type,
        "target_ip": target_ip,
        "target_port": destination_port,
        "protocol": protocol or "TCP",
        "direction": direction,
        "operational_impact": impact,
        "reason": reason,
        "requires_approval": action_type in ("firewall_block", "rate_limit", "process_review"),
    }
