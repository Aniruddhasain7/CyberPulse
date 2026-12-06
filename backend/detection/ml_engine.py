import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from config import Config


FEATURE_NAMES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

CLASSES = [
    "Benign",
    "Bot",
    "DDoS",
    "DoS GoldenEye",
    "DoS Hulk",
    "DoS Slowhttptest",
    "DoS slowloris",
    "FTP-Patator",
    "PortScan",
    "SSH-Patator",
    "Web Attack - Brute Force",
    "Web Attack - XSS",
]


_scaler = None
_iso_forest = None
_rf_clf = None

ACTIVE_IDLE_THRESHOLD_US = 5_000_000.0


def normalize_attack_label(label: Any) -> str:
    """Normalize CIC-IDS2017 class names (including encoding artifacts) into clean display labels."""
    text = str(label or "Benign").strip()
    if not text:
        return "Benign"
    if text.lower() in ("benign", "normal", "normal traffic"):
        return "Benign"
    text = text.replace("\ufffd", "-").replace("\u2013", "-").replace("\u2014", "-")
    while "  " in text:
        text = text.replace("  ", " ")
    if "Web Attack" in text and "Brute Force" in text:
        return "Web Attack - Brute Force"
    if "Web Attack" in text and "XSS" in text:
        return "Web Attack - XSS"
    if "Web Attack" in text and "Sql Injection" in text:
        return "Web Attack - SQL Injection"
    return text


def _active_feature_names() -> list[str]:
    if _scaler is not None and hasattr(_scaler, "feature_names_in_"):
        return [str(c) for c in _scaler.feature_names_in_]
    return list(FEATURE_NAMES)


def ensure_netguard_models(force_reload: bool = False) -> bool:
    global _scaler, _iso_forest, _rf_clf
    bundled_dir = Config.NETGUARD_MODELS_DIR
    writable_dir = Config.DATA_DIR / "netguard_ai_models"

    def _paths(d: Path):
        return (
            d / "scaler.joblib",
            d / "isolation_forest.joblib",
            d / "random_forest.joblib",
        )

    scaler_p, iso_p, rf_p = _paths(bundled_dir)
    if not (scaler_p.exists() and iso_p.exists() and rf_p.exists()):
        scaler_p, iso_p, rf_p = _paths(writable_dir)
        if not (scaler_p.exists() and iso_p.exists() and rf_p.exists()):
            raise FileNotFoundError(
                f"Pre-trained CIC-IDS2017 model artifacts not found in {bundled_dir} or {writable_dir}. "
                "Run backend/ml/cyber_training.ipynb to generate scaler.joblib, isolation_forest.joblib, and random_forest.joblib."
            )

    if _scaler is None or _iso_forest is None or _rf_clf is None or force_reload:
        # Ensure NumPy 2.x pickle compatibility stub is registered when frozen with PyInstaller
        try:
            import numpy._core.multiarray  # noqa: F401
        except ImportError:
            pass
        _scaler = joblib.load(scaler_p)
        _iso_forest = joblib.load(iso_p)
        _rf_clf = joblib.load(rf_p)
        feat_names = _active_feature_names()
        for name, model in (("scaler", _scaler), ("isolation_forest", _iso_forest), ("random_forest", _rf_clf)):
            if int(getattr(model, "n_features_in_", len(feat_names))) != len(feat_names):
                raise ValueError(f"Bundled {name} feature count mismatch.")

    return True


def _stats_summary(values: list[float] | np.ndarray) -> tuple[float, float, float, float, float]:
    """Return (max, min, mean, std, var) using sample std (ddof=1 when len > 1)."""
    if len(values) == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=float)
    mx = float(np.max(arr))
    mn = float(np.min(arr))
    mean = float(np.mean(arr))
    if len(arr) > 1:
        var = float(np.var(arr, ddof=1))
        std = float(np.sqrt(var))
    else:
        var = 0.0
        std = 0.0
    return mx, mn, mean, std, var


def _iat_summary_us(times: list[float]) -> tuple[float, float, float, float, float]:
    """Return (total, mean, std, max, min) of inter-arrival times in microseconds."""
    if len(times) < 2:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    sorted_t = np.sort(np.asarray(times, dtype=float))
    iats_us = np.maximum(np.diff(sorted_t) * 1_000_000.0, 0.0)
    total = float(np.sum(iats_us))
    mx, mn, mean, std, _ = _stats_summary(iats_us)
    return total, mean, std, mx, mn


def _active_idle_stats_us(times: list[float]) -> tuple[list[float], list[float]]:
    """Split packet timestamps into active bursts and idle gaps using CICFlowMeter's 5s threshold."""
    if len(times) < 2:
        return [], []
    sorted_t = np.sort(np.asarray(times, dtype=float))
    iats_us = np.maximum(np.diff(sorted_t) * 1_000_000.0, 0.0)

    active_durations: list[float] = []
    idle_durations: list[float] = []
    current_active = 0.0
    for gap in iats_us:
        if gap >= ACTIVE_IDLE_THRESHOLD_US:
            if current_active > 0.0:
                active_durations.append(current_active)
            idle_durations.append(float(gap))
            current_active = 0.0
        else:
            current_active += float(gap)
    if idle_durations and current_active > 0.0:
        active_durations.append(current_active)
    return active_durations, idle_durations


def extract_cicids_features_from_flow(flow: dict) -> dict[str, float]:
    """Compute the 70 CIC-IDS2017 flow features from bidirectional FlowBuilder telemetry."""
    feature_names = _active_feature_names()
    feats = {name: 0.0 for name in feature_names}

    dst_port = flow.get("destination_port")
    try:
        feats["Destination Port"] = float(int(dst_port)) if dst_port is not None else 0.0
    except (ValueError, TypeError):
        feats["Destination Port"] = 0.0

    fwd_lens = [float(x) for x in (flow.get("fwd_lengths") or [])]
    bwd_lens = [float(x) for x in (flow.get("bwd_lengths") or [])]
    all_lens = fwd_lens + bwd_lens

    fwd_times = [float(x) for x in (flow.get("fwd_times") or [])]
    bwd_times = [float(x) for x in (flow.get("bwd_times") or [])]
    all_times = [float(x) for x in (flow.get("all_times") or (fwd_times + bwd_times))]

    duration_sec = float(flow.get("duration", 0.0) or 0.0)
    if duration_sec <= 0.0 and len(all_times) >= 2:
        duration_sec = max(max(all_times) - min(all_times), 0.0)
    duration_us = max(duration_sec * 1_000_000.0, 0.0)
    safe_dur_sec = max(duration_sec, 1e-6)

    fwd_pkts = len(fwd_lens)
    bwd_pkts = len(bwd_lens)
    total_pkts = fwd_pkts + bwd_pkts
    fwd_bytes = float(sum(fwd_lens))
    bwd_bytes = float(sum(bwd_lens))
    total_bytes = fwd_bytes + bwd_bytes

    f_max, f_min, f_mean, f_std, _ = _stats_summary(fwd_lens)
    b_max, b_min, b_mean, b_std, _ = _stats_summary(bwd_lens)
    p_max, p_min, p_mean, p_std, p_var = _stats_summary(all_lens)

    _, flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min = _iat_summary_us(all_times)
    fwd_iat_tot, fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = _iat_summary_us(fwd_times)
    bwd_iat_tot, bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = _iat_summary_us(bwd_times)

    active_list, idle_list = _active_idle_stats_us(all_times)
    act_max, act_min, act_mean, act_std, _ = _stats_summary(active_list)
    idle_max, idle_min, idle_mean, idle_std, _ = _stats_summary(idle_list)

    flags = flow.get("flags") or {}
    protocol = str(flow.get("protocol", "TCP")).upper()
    is_tcp = protocol == "TCP"

    fwd_hdr_len = float(flow.get("fwd_header_len", 0) or 0.0)
    bwd_hdr_len = float(flow.get("bwd_header_len", 0) or 0.0)

    feats.update({
        "Flow Duration": round(duration_us, 4),
        "Total Fwd Packets": float(fwd_pkts),
        "Total Backward Packets": float(bwd_pkts),
        "Total Length of Fwd Packets": fwd_bytes,
        "Total Length of Bwd Packets": bwd_bytes,
        "Fwd Packet Length Max": f_max,
        "Fwd Packet Length Min": f_min,
        "Fwd Packet Length Mean": round(f_mean, 4),
        "Fwd Packet Length Std": round(f_std, 4),
        "Bwd Packet Length Max": b_max,
        "Bwd Packet Length Min": b_min,
        "Bwd Packet Length Mean": round(b_mean, 4),
        "Bwd Packet Length Std": round(b_std, 4),
        "Flow Bytes/s": round(total_bytes / safe_dur_sec, 4),
        "Flow Packets/s": round(total_pkts / safe_dur_sec, 4),
        "Flow IAT Mean": round(flow_iat_mean, 4),
        "Flow IAT Std": round(flow_iat_std, 4),
        "Flow IAT Max": round(flow_iat_max, 4),
        "Flow IAT Min": round(flow_iat_min, 4),
        "Fwd IAT Total": round(fwd_iat_tot, 4),
        "Fwd IAT Mean": round(fwd_iat_mean, 4),
        "Fwd IAT Std": round(fwd_iat_std, 4),
        "Fwd IAT Max": round(fwd_iat_max, 4),
        "Fwd IAT Min": round(fwd_iat_min, 4),
        "Bwd IAT Total": round(bwd_iat_tot, 4),
        "Bwd IAT Mean": round(bwd_iat_mean, 4),
        "Bwd IAT Std": round(bwd_iat_std, 4),
        "Bwd IAT Max": round(bwd_iat_max, 4),
        "Bwd IAT Min": round(bwd_iat_min, 4),
        "Fwd PSH Flags": 1.0 if (flow.get("fwd_psh", 0) or 0) > 0 else 0.0,
        "Fwd URG Flags": 1.0 if (flow.get("fwd_urg", 0) or 0) > 0 else 0.0,
        "Fwd Header Length": fwd_hdr_len,
        "Bwd Header Length": bwd_hdr_len,
        "Fwd Packets/s": round(fwd_pkts / safe_dur_sec, 4),
        "Bwd Packets/s": round(bwd_pkts / safe_dur_sec, 4),
        "Min Packet Length": p_min,
        "Max Packet Length": p_max,
        "Packet Length Mean": round(p_mean, 4),
        "Packet Length Std": round(p_std, 4),
        "Packet Length Variance": round(p_var, 4),
        "FIN Flag Count": 1.0 if (flags.get("fin", 0) or 0) > 0 else 0.0,
        "SYN Flag Count": 1.0 if (flags.get("syn", 0) or 0) > 0 else 0.0,
        "RST Flag Count": 1.0 if (flags.get("rst", 0) or 0) > 0 else 0.0,
        "PSH Flag Count": 1.0 if (flags.get("psh", 0) or 0) > 0 else 0.0,
        "ACK Flag Count": 1.0 if (flags.get("ack", 0) or 0) > 0 else 0.0,
        "URG Flag Count": 1.0 if (flags.get("urg", 0) or 0) > 0 else 0.0,
        "CWE Flag Count": 1.0 if (flags.get("cwe", 0) or 0) > 0 else 0.0,
        "ECE Flag Count": 1.0 if (flags.get("ece", 0) or 0) > 0 else 0.0,
        "Down/Up Ratio": float(int(bwd_pkts / fwd_pkts)) if fwd_pkts > 0 else 0.0,
        "Average Packet Size": round(total_bytes / max(total_pkts, 1), 4),
        "Avg Fwd Segment Size": round(f_mean, 4),
        "Avg Bwd Segment Size": round(b_mean, 4),
        "Fwd Header Length.1": fwd_hdr_len,
        "Subflow Fwd Packets": float(fwd_pkts),
        "Subflow Fwd Bytes": fwd_bytes,
        "Subflow Bwd Packets": float(bwd_pkts),
        "Subflow Bwd Bytes": bwd_bytes,
        "Init_Win_bytes_forward": float(flow.get("init_fwd_win", 0) or 0) if is_tcp else -1.0,
        "Init_Win_bytes_backward": float(flow.get("init_bwd_win", 0) or 0) if is_tcp else -1.0,
        "act_data_pkt_fwd": float(flow.get("act_data_pkt_fwd", 0) or 0),
        "min_seg_size_forward": float(flow.get("min_seg_size_forward", 20 if is_tcp else 8) or 0),
        "Active Mean": round(act_mean, 4),
        "Active Std": round(act_std, 4),
        "Active Max": round(act_max, 4),
        "Active Min": round(act_min, 4),
        "Idle Mean": round(idle_mean, 4),
        "Idle Std": round(idle_std, 4),
        "Idle Max": round(idle_max, 4),
        "Idle Min": round(idle_min, 4),
    })

    return {name: float(feats.get(name, 0.0)) for name in feature_names}


def extract_event_features(event_dict: dict) -> dict[str, float]:
    """
    Derive the 70 CIC-IDS2017 model features from a normalized security event.
    Supports:
    1) Pre-extracted `cicids_features` or direct CIC-IDS2017 feature keys in `raw_data`
    2) Bidirectional `flow_telemetry` from Scapy FlowBuilder
    3) Summary network statistics (`packet_rate`, `byte_rate`, `duration`, `syn_count`, `ack_count`)
    4) Host-only events (Windows Event Log / Process Monitor), mapped safely to baseline flow values
    """
    feature_names = _active_feature_names()
    raw = event_dict.get("raw_data") or {}

    direct_feats = raw.get("cicids_features") or event_dict.get("cicids_features")
    if isinstance(direct_feats, dict) and direct_feats:
        return {name: float(direct_feats.get(name, 0.0) or 0.0) for name in feature_names}

    flow_tel = raw.get("flow_telemetry") or event_dict.get("flow_telemetry")
    if isinstance(flow_tel, dict) and flow_tel:
        return extract_cicids_features_from_flow(flow_tel)

    # Check if raw_data already contains multiple CIC-IDS2017 feature columns directly
    matched_direct = sum(1 for k in feature_names if k in raw)
    if matched_direct >= 5:
        return {name: float(raw.get(name, 0.0) or 0.0) for name in feature_names}

    feats = {name: 0.0 for name in feature_names}
    dst_port = event_dict.get("destination_port")
    try:
        feats["Destination Port"] = float(int(dst_port)) if dst_port is not None else 0.0
    except (ValueError, TypeError):
        feats["Destination Port"] = 0.0

    pkt_rate = float(raw.get("packet_rate", 0.0) or 0.0)
    byte_rate = float(raw.get("byte_rate", 0.0) or 0.0)
    duration_sec = float(raw.get("duration", 0.0) or 0.0)
    syn_count = float(raw.get("syn_count", 0.0) or 0.0)
    ack_count = float(raw.get("ack_count", 0.0) or 0.0)

    is_network = (
        pkt_rate > 0
        or byte_rate > 0
        or duration_sec > 0
        or syn_count > 0
        or str(event_dict.get("protocol", "")).upper() in ("TCP", "UDP", "ICMP")
    )

    if not is_network:
        return feats

    safe_dur = max(duration_sec, 0.0001)
    est_total_pkts = max(int(round(pkt_rate * safe_dur)), int(syn_count + ack_count), 2) if (pkt_rate > 0 or syn_count > 0) else 2
    est_fwd_pkts = max(1, est_total_pkts // 2)
    est_bwd_pkts = max(0, est_total_pkts - est_fwd_pkts)
    est_total_bytes = max(float(byte_rate * safe_dur), float(est_total_pkts * 40))
    avg_pkt_size = est_total_bytes / max(est_total_pkts, 1)
    est_fwd_bytes = avg_pkt_size * est_fwd_pkts
    est_bwd_bytes = max(0.0, est_total_bytes - est_fwd_bytes)
    dur_us = duration_sec * 1_000_000.0
    iat_us = dur_us / max(est_total_pkts - 1, 1)

    feats.update({
        "Flow Duration": round(dur_us, 4),
        "Total Fwd Packets": float(est_fwd_pkts),
        "Total Backward Packets": float(est_bwd_pkts),
        "Total Length of Fwd Packets": round(est_fwd_bytes, 4),
        "Total Length of Bwd Packets": round(est_bwd_bytes, 4),
        "Fwd Packet Length Max": round(avg_pkt_size * 1.4, 4),
        "Fwd Packet Length Min": round(max(0.0, avg_pkt_size * 0.4), 4),
        "Fwd Packet Length Mean": round(avg_pkt_size, 4),
        "Fwd Packet Length Std": round(avg_pkt_size * 0.35, 4),
        "Bwd Packet Length Max": round(avg_pkt_size * 1.4, 4) if est_bwd_pkts > 0 else 0.0,
        "Bwd Packet Length Min": round(max(0.0, avg_pkt_size * 0.4), 4) if est_bwd_pkts > 0 else 0.0,
        "Bwd Packet Length Mean": round(avg_pkt_size, 4) if est_bwd_pkts > 0 else 0.0,
        "Bwd Packet Length Std": round(avg_pkt_size * 0.35, 4) if est_bwd_pkts > 0 else 0.0,
        "Flow Bytes/s": round(byte_rate or (est_total_bytes / safe_dur), 4),
        "Flow Packets/s": round(pkt_rate or (est_total_pkts / safe_dur), 4),
        "Flow IAT Mean": round(iat_us, 4),
        "Flow IAT Max": round(iat_us * 1.5, 4),
        "Flow IAT Min": round(iat_us * 0.5, 4),
        "Fwd IAT Total": round(dur_us, 4),
        "Fwd IAT Mean": round(dur_us / max(est_fwd_pkts - 1, 1), 4) if est_fwd_pkts > 1 else 0.0,
        "Fwd IAT Max": round(dur_us / max(est_fwd_pkts - 1, 1), 4) if est_fwd_pkts > 1 else 0.0,
        "Fwd Header Length": float(est_fwd_pkts * 20),
        "Bwd Header Length": float(est_bwd_pkts * 20),
        "Fwd Packets/s": round(est_fwd_pkts / safe_dur, 4),
        "Bwd Packets/s": round(est_bwd_pkts / safe_dur, 4),
        "Min Packet Length": round(max(0.0, avg_pkt_size * 0.4), 4),
        "Max Packet Length": round(avg_pkt_size * 1.4, 4),
        "Packet Length Mean": round(avg_pkt_size, 4),
        "Packet Length Std": round(avg_pkt_size * 0.35, 4),
        "Packet Length Variance": round((avg_pkt_size * 0.35) ** 2, 4),
        "SYN Flag Count": 1.0 if syn_count > 0 else 0.0,
        "ACK Flag Count": 1.0 if ack_count > 0 else 0.0,
        "PSH Flag Count": 1.0 if est_total_bytes > est_total_pkts * 40 else 0.0,
        "Down/Up Ratio": float(int(est_bwd_pkts / max(est_fwd_pkts, 1))),
        "Average Packet Size": round(avg_pkt_size, 4),
        "Avg Fwd Segment Size": round(avg_pkt_size, 4),
        "Avg Bwd Segment Size": round(avg_pkt_size, 4) if est_bwd_pkts > 0 else 0.0,
        "Fwd Header Length.1": float(est_fwd_pkts * 20),
        "Subflow Fwd Packets": float(est_fwd_pkts),
        "Subflow Fwd Bytes": round(est_fwd_bytes, 4),
        "Subflow Bwd Packets": float(est_bwd_pkts),
        "Subflow Bwd Bytes": round(est_bwd_bytes, 4),
        "Init_Win_bytes_forward": 8192.0,
        "Init_Win_bytes_backward": 8192.0 if est_bwd_pkts > 0 else 0.0,
        "act_data_pkt_fwd": float(max(0, est_fwd_pkts - 1)),
        "min_seg_size_forward": 20.0,
    })

    return {name: float(feats.get(name, 0.0)) for name in feature_names}


def _tree_path_contributions(
    rf_model,
    x_scaled_row: np.ndarray,
    class_idx: int,
    raw_values: dict[str, float],
    feature_names: list[str],
) -> list[dict]:
    """
    Compute exact additive Tree-Path (Saabas / TreeSHAP-style) feature contributions
    for the predicted class across all decision trees in the RandomForestClassifier.
    """
    n_features = len(feature_names)
    total_contribs = np.zeros(n_features, dtype=float)
    estimators = rf_model.estimators_

    for tree in estimators:
        tree_ = tree.tree_
        node_indicator = tree.decision_path(x_scaled_row.reshape(1, -1))
        node_index = node_indicator.indices[node_indicator.indptr[0]:node_indicator.indptr[1]]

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
            if 0 <= feat_idx < n_features:
                delta = node_prob(next_node) - node_prob(curr_node)
                total_contribs[feat_idx] += delta

    total_contribs /= max(len(estimators), 1)
    results = []
    for idx, fname in enumerate(feature_names):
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


def analyze_event_ml(event_dict: dict) -> dict:
    """Run Isolation Forest + Random Forest + TreeSHAP attribution + hybrid context analysis."""
    ensure_netguard_models()
    t_start = time.perf_counter()

    feature_names = _active_feature_names()
    feat_dict = extract_event_features(event_dict)
    df = pd.DataFrame([[feat_dict[c] for c in feature_names]], columns=feature_names)
    scaled = _scaler.transform(df)

    # 1. Isolation Forest anomaly detection
    iso_pred = int(_iso_forest.predict(scaled)[0])  # -1 anomaly, 1 normal
    raw_decision = float(_iso_forest.decision_function(scaled)[0])
    anomaly_score = float(np.clip(0.5 - raw_decision * 1.8, 0.0, 1.0))
    is_anomaly = iso_pred == -1 or anomaly_score >= 0.55

    # 2. Random Forest supervised classification
    probs = _rf_clf.predict_proba(scaled)[0]
    pred_idx = int(np.argmax(probs))
    rf_label = normalize_attack_label(_rf_clf.classes_[pred_idx])
    rf_confidence = float(probs[pred_idx])

    # 3. Tree-path SHAP feature explanation
    shap_top = _tree_path_contributions(_rf_clf, scaled[0], pred_idx, feat_dict, feature_names)

    # 4. Hybrid rule + ML context notes
    final_label = rf_label
    final_confidence = rf_confidence
    hybrid_notes = []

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
            normalize_attack_label(cls): round(float(p), 4)
            for cls, p in zip(_rf_clf.classes_, probs)
        },
        "shap_explanation": shap_top,
        "hybrid_notes": " ".join(hybrid_notes),
        "latency_ms": latency_ms,
    }


def get_netguard_ml_status() -> dict:
    ensure_netguard_models()
    return {
        "dataset": "CIC-IDS2017",
        "isolation_forest_loaded": _iso_forest is not None,
        "random_forest_loaded": _rf_clf is not None,
        "shap_mode": "TreeSHAP Path Attribution (scikit-learn)",
        "features": _active_feature_names(),
        "classes": [normalize_attack_label(c) for c in _rf_clf.classes_] if _rf_clf is not None else [],
        "rf_estimators": int(getattr(_rf_clf, "n_estimators", 0)) if _rf_clf is not None else 0,
        "rf_max_depth": int(getattr(_rf_clf, "max_depth", 0) or 0) if _rf_clf is not None else 0,
        "iso_estimators": int(getattr(_iso_forest, "n_estimators", 0)) if _iso_forest is not None else 0,
        "iso_contamination": float(getattr(_iso_forest, "contamination", 0.05)) if _iso_forest is not None else 0.0,
    }
