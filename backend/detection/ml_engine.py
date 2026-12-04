import json
import math
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from config import Config
from ml.train_models import FEATURE_NAMES, train_and_evaluate

try:
    import shap  # type: ignore
    HAS_SHAP = True
except Exception:
    HAS_SHAP = False


_scaler = None
_iso_forest = None
_rf_clf = None
_eval_report = None

HIGH_RISK_PORTS = {4444, 1337, 6667, 31337, 5555, 8443, 9001, 19999}
MEDIUM_RISK_PORTS = {21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5900}
LOW_RISK_PORTS = {80, 443, 53, 123}


def ensure_cyberpulse_models(force_retrain: bool = False) -> bool:
    global _scaler, _iso_forest, _rf_clf, _eval_report
    bundled_dir = Config.CYBERPULSE_MODELS_DIR
    writable_dir = Config.DATA_DIR / "cyberpulse_models"

    def _paths(d: Path):
        return (
            d / "scaler.joblib",
            d / "isolation_forest.joblib",
            d / "random_forest.joblib",
            d / "evaluation_report.json",
        )

    models_dir = bundled_dir
    scaler_p, iso_p, rf_p, eval_p = _paths(models_dir)
    if force_retrain or not (scaler_p.exists() and iso_p.exists() and rf_p.exists() and eval_p.exists()):
        models_dir = writable_dir
        scaler_p, iso_p, rf_p, eval_p = _paths(models_dir)
        if force_retrain or not (scaler_p.exists() and iso_p.exists() and rf_p.exists() and eval_p.exists()):
            _eval_report = train_and_evaluate(models_dir)

    if _scaler is None or _iso_forest is None or _rf_clf is None or force_retrain:
        _scaler = joblib.load(scaler_p)
        _iso_forest = joblib.load(iso_p)
        _rf_clf = joblib.load(rf_p)
        if eval_p.exists():
            _eval_report = json.loads(eval_p.read_text(encoding="utf-8"))

    return True


def _is_external_ip(ip: str | None) -> float:
    if not ip:
        return 0.0
    s = str(ip).strip()
    if s in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):
        return 0.0
    if s.startswith(("10.", "192.168.", "169.254.")):
        return 0.0
    if s.startswith("172."):
        parts = s.split(".")
        if len(parts) > 1 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return 0.0
    return 1.0


def _port_risk(port: Any) -> float:
    if port is None:
        return 0.1
    try:
        p = int(port)
    except (ValueError, TypeError):
        return 0.1
    if p in HIGH_RISK_PORTS:
        return 0.92
    if p in MEDIUM_RISK_PORTS:
        return 0.55
    if p in LOW_RISK_PORTS:
        return 0.12
    if p > 1024:
        return 0.35
    return 0.2


def extract_event_features(event_dict: dict) -> dict[str, float]:
    """Derive the 14 model features deterministically from a normalized security event."""
    source = str(event_dict.get("source", "")).lower()
    category = str(event_dict.get("category", "")).lower()
    event_type = str(event_dict.get("event_type", "")).lower()
    raw = event_dict.get("raw_data") or {}

    is_net = 1.0 if ("network" in source or "flow" in source or event_dict.get("protocol") in ("TCP", "UDP", "ICMP")) else 0.0
    is_auth = 1.0 if ("auth" in category or "login" in event_type or "4625" in str(event_dict.get("event_code", "")) or "security" in source and "auth" in event_type) else 0.0
    is_proc = 1.0 if ("process" in source or "process" in category or "4688" in str(event_dict.get("event_code", "")) or bool(event_dict.get("process_name"))) else 0.0

    # Ensure mutually informative indicators
    if not (is_net or is_auth or is_proc):
        is_net = 1.0

    failed_auth = float(raw.get("failed_attempts", 0))
    if failed_auth == 0 and is_auth and ("fail" in event_type or "brute" in category):
        failed_auth = float(raw.get("burst_count", 5))

    dst_port = event_dict.get("destination_port")
    port_risk = float(raw.get("dest_port_risk_override", _port_risk(dst_port)))

    pkt_rate = float(raw.get("packet_rate", 0.0))
    byte_rate = float(raw.get("byte_rate", 0.0))
    duration = float(raw.get("duration", 0.0))
    syn_count = float(raw.get("syn_count", 0.0))
    ack_count = float(raw.get("ack_count", 0.0))
    syn_ack_ratio = syn_count / max(ack_count, 1.0) if (syn_count > 0 or ack_count > 0) else 0.0

    proc_score = float(raw.get("process_suspicion_score", 0.0))
    if proc_score == 0.0 and event_dict.get("process_name"):
        pname = str(event_dict.get("process_name", "")).lower()
        details = str(event_dict.get("details", "")).lower()
        score = 0.1
        if any(k in pname for k in ("powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "certutil")):
            score += 0.35
        if any(k in details for k in ("-enc", "encodedcommand", "bypass", "\\temp\\", "appdata", "whoami", "net user", "curl ", "wget ")):
            score += 0.45
        proc_score = min(1.0, score)

    off_hours = float(raw.get("off_hours", 0.0))
    ext_ip = float(raw.get("external_ip_flag", _is_external_ip(event_dict.get("destination_ip") or event_dict.get("source_ip"))))
    freq = float(raw.get("event_frequency_per_min", 2.0))

    sev = str(event_dict.get("severity", "Low")).lower()
    sev_map = {"none": 0.05, "low": 0.2, "medium": 0.55, "high": 0.78, "critical": 0.92}
    sev_weight = float(raw.get("rule_severity_weight", sev_map.get(sev, 0.25)))

    return {
        "source_is_network": is_net,
        "source_is_auth": is_auth,
        "source_is_process": is_proc,
        "failed_auth_count": failed_auth,
        "dest_port_risk": round(port_risk, 4),
        "packet_rate_log": round(math.log1p(max(pkt_rate, 0.0)), 4),
        "byte_rate_log": round(math.log1p(max(byte_rate, 0.0)), 4),
        "flow_duration_log": round(math.log1p(max(duration, 0.0)), 4),
        "syn_ack_ratio": round(syn_ack_ratio, 4),
        "process_suspicion_score": round(proc_score, 4),
        "off_hours_indicator": off_hours,
        "external_ip_flag": ext_ip,
        "event_frequency_per_min": round(freq, 2),
        "rule_severity_weight": round(sev_weight, 4),
    }


def _tree_path_contributions(rf_model, x_scaled_row: np.ndarray, class_idx: int, raw_values: dict[str, float]) -> list[dict]:
    """
    Compute exact additive Tree-Path (Saabas / TreeSHAP-style) feature contributions
    for the predicted class across all decision trees in the RandomForestClassifier.
    Uses `shap.TreeExplainer` when `shap` is installed, otherwise exact sklearn tree-path decomposition.
    """
    if HAS_SHAP:
        try:
            explainer = shap.TreeExplainer(rf_model)
            shap_vals = explainer.shap_values(x_scaled_row.reshape(1, -1))
            if isinstance(shap_vals, list):
                contribs = shap_vals[class_idx][0]
            elif getattr(shap_vals, "ndim", 0) == 3:
                contribs = shap_vals[0, :, class_idx]
            else:
                contribs = shap_vals[0]
            results = []
            for idx, fname in enumerate(FEATURE_NAMES):
                c = float(contribs[idx])
                results.append({
                    "feature": fname,
                    "value": raw_values.get(fname, 0.0),
                    "contribution": round(c, 4),
                    "direction": "increases threat likelihood" if c >= 0 else "supports benign baseline",
                    "method": "SHAP TreeExplainer",
                })
            results.sort(key=lambda item: abs(item["contribution"]), reverse=True)
            return results[:6]
        except Exception:
            pass

    n_features = len(FEATURE_NAMES)
    total_contribs = np.zeros(n_features, dtype=float)
    estimators = rf_model.estimators_

    for tree in estimators:
        tree_ = tree.tree_
        node_indicator = tree.decision_path(x_scaled_row.reshape(1, -1))
        node_index = node_indicator.indices[node_indicator.indptr[0]:node_indicator.indptr[1]]

        # Compute normalized class probability at each node in path
        def node_prob(nid: int) -> float:
            vals = tree_.value[nid][0]
            total = float(np.sum(vals))
            if total <= 0:
                return 0.0
            return float(vals[class_idx] / total)

        for i in range(len(node_index) - 1):
            curr_node = int(node_index[i])
            next_node = int(node_index[i + 1])
            feat_idx = int(tree_.feature[curr_node])
            if feat_idx >= 0:
                delta = node_prob(next_node) - node_prob(curr_node)
                total_contribs[feat_idx] += delta

    total_contribs /= max(len(estimators), 1)
    results = []
    for idx, fname in enumerate(FEATURE_NAMES):
        c = float(total_contribs[idx])
        results.append({
            "feature": fname,
            "value": raw_values.get(fname, 0.0),
            "contribution": round(c, 4),
            "direction": "increases threat likelihood" if c >= 0 else "supports benign baseline",
            "method": "TreeSHAP Path Attribution",
        })
    results.sort(key=lambda item: abs(item["contribution"]), reverse=True)
    return results[:6]


def analyze_event_ml(event_dict: dict, onnx_prediction: str | None = None, onnx_confidence: float | None = None) -> dict:
    """Run Isolation Forest + Random Forest + TreeSHAP attribution + hybrid context analysis."""
    ensure_cyberpulse_models()
    t_start = time.perf_counter()

    feat_dict = extract_event_features(event_dict)
    df = pd.DataFrame([[feat_dict[c] for c in FEATURE_NAMES]], columns=FEATURE_NAMES)
    scaled = _scaler.transform(df)

    # 1. Isolation Forest anomaly detection
    iso_pred = int(_iso_forest.predict(scaled)[0])  # -1 anomaly, 1 normal
    # decision_function > 0 means normal, < 0 means anomalous
    raw_decision = float(_iso_forest.decision_function(scaled)[0])
    anomaly_score = float(np.clip(0.5 - raw_decision * 1.8, 0.0, 1.0))
    is_anomaly = iso_pred == -1 or anomaly_score >= 0.55

    # 2. Random Forest supervised classification
    probs = _rf_clf.predict_proba(scaled)[0]
    pred_idx = int(np.argmax(probs))
    rf_label = str(_rf_clf.classes_[pred_idx])
    rf_confidence = float(probs[pred_idx])

    # 3. Tree-path SHAP feature explanation
    shap_top = _tree_path_contributions(_rf_clf, scaled[0], pred_idx, feat_dict)

    # 4. Hybrid integration with ONNX NIDS flow prediction when available
    final_label = rf_label
    final_confidence = rf_confidence
    hybrid_notes = []

    if onnx_prediction and onnx_prediction.strip().lower() not in ("benign", "normal", "normal traffic"):
        hybrid_notes.append(f"ONNX 77-feature NIDS classified flow as {onnx_prediction} ({round((onnx_confidence or 0)*100)}%).")
        if rf_label == "Benign" and (onnx_confidence or 0) >= 0.75:
            final_label = onnx_prediction
            final_confidence = float(onnx_confidence or rf_confidence)
        elif (onnx_confidence or 0) > rf_confidence:
            final_label = onnx_prediction
            final_confidence = round((rf_confidence + float(onnx_confidence or 0)) / 2.0, 4)

    if is_anomaly:
        hybrid_notes.append(
            f"Isolation Forest flagged an anomaly (score {anomaly_score:.2f} vs normal baseline)."
        )
    else:
        hybrid_notes.append(
            f"Isolation Forest anomaly score {anomaly_score:.2f} is within normal range."
        )

    hybrid_notes.append(
        f"Random Forest classified as '{final_label}' ({round(final_confidence * 100, 1)}% confidence). "
        "ML predictions are investigation indicators, not unquestionable proof."
    )

    latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    return {
        "features": feat_dict,
        "anomaly_score": round(anomaly_score, 4),
        "is_anomaly": bool(is_anomaly),
        "ml_prediction": final_label,
        "ml_confidence": round(final_confidence, 4),
        "rf_probabilities": {
            str(cls): round(float(p), 4) for cls, p in zip(_rf_clf.classes_, probs)
        },
        "shap_explanation": shap_top,
        "hybrid_notes": " ".join(hybrid_notes),
        "latency_ms": latency_ms,
    }


def get_cyberpulse_ml_status() -> dict:
    ensure_cyberpulse_models()
    return {
        "isolation_forest_loaded": _iso_forest is not None,
        "random_forest_loaded": _rf_clf is not None,
        "shap_mode": "SHAP TreeExplainer" if HAS_SHAP else "TreeSHAP Path Attribution (scikit-learn)",
        "features": FEATURE_NAMES,
        "classes": list(_rf_clf.classes_) if _rf_clf is not None else [],
        "evaluation": _eval_report or {},
    }
