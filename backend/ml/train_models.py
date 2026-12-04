import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES = [
    "source_is_network",
    "source_is_auth",
    "source_is_process",
    "failed_auth_count",
    "dest_port_risk",
    "packet_rate_log",
    "byte_rate_log",
    "flow_duration_log",
    "syn_ack_ratio",
    "process_suspicion_score",
    "off_hours_indicator",
    "external_ip_flag",
    "event_frequency_per_min",
    "rule_severity_weight",
]

CLASSES = [
    "Benign",
    "Brute Force / Auth Failure",
    "Suspicious Network C2",
    "Unusual Process Execution",
    "PortScan",
]


def generate_labelled_dataset(n_samples: int = 3200, seed: int = 42) -> tuple[pd.DataFrame, np.ndarray]:
    """Generate a reproducible labelled benchmark dataset with realistic overlap for training & held-out evaluation."""
    rng = np.random.default_rng(seed)
    rows = []
    labels = []

    counts = {
        "Benign": int(n_samples * 0.45),
        "Brute Force / Auth Failure": int(n_samples * 0.15),
        "Suspicious Network C2": int(n_samples * 0.15),
        "Unusual Process Execution": int(n_samples * 0.13),
        "PortScan": n_samples - int(n_samples * 0.45) - int(n_samples * 0.15) * 2 - int(n_samples * 0.13),
    }

    for _ in range(counts["Benign"]):
        src_type = rng.choice(["net", "auth", "proc"], p=[0.6, 0.25, 0.15])
        rows.append([
            1.0 if src_type == "net" else 0.0,
            1.0 if src_type == "auth" else 0.0,
            1.0 if src_type == "proc" else 0.0,
            float(rng.choice([0, 0, 0, 1, 2], p=[0.7, 0.1, 0.1, 0.07, 0.03])) if src_type == "auth" else 0.0,
            float(rng.uniform(0.05, 0.35)),
            float(rng.uniform(0.2, 3.2)) if src_type == "net" else 0.0,
            float(rng.uniform(2.0, 8.5)) if src_type == "net" else 0.0,
            float(rng.uniform(0.05, 2.2)) if src_type == "net" else 0.0,
            float(rng.uniform(0.1, 0.8)) if src_type == "net" else 0.0,
            float(rng.uniform(0.0, 0.22)) if src_type == "proc" else 0.0,
            float(rng.choice([0.0, 1.0], p=[0.85, 0.15])),
            float(rng.choice([0.0, 1.0], p=[0.55, 0.45])) if src_type == "net" else 0.0,
            float(rng.uniform(1.0, 5.0)),
            float(rng.uniform(0.05, 0.25)),
        ])
        labels.append("Benign")

    for _ in range(counts["Brute Force / Auth Failure"]):
        rows.append([
            0.0,
            1.0,
            0.0,
            float(rng.integers(4, 28)),
            float(rng.uniform(0.35, 0.65)),
            float(rng.uniform(0.0, 1.2)),
            float(rng.uniform(0.0, 3.0)),
            float(rng.uniform(0.0, 1.0)),
            float(rng.uniform(0.0, 0.6)),
            float(rng.uniform(0.0, 0.15)),
            float(rng.choice([0.0, 1.0], p=[0.4, 0.6])),
            float(rng.choice([0.0, 1.0], p=[0.25, 0.75])),
            float(rng.uniform(6.0, 30.0)),
            float(rng.uniform(0.55, 0.90)),
        ])
        labels.append("Brute Force / Auth Failure")

    for _ in range(counts["Suspicious Network C2"]):
        rows.append([
            1.0,
            0.0,
            0.0,
            0.0,
            float(rng.uniform(0.70, 0.98)),
            float(rng.uniform(2.8, 7.2)),
            float(rng.uniform(7.5, 14.5)),
            float(rng.uniform(1.2, 4.5)),
            float(rng.uniform(0.7, 3.5)),
            float(rng.uniform(0.0, 0.2)),
            float(rng.choice([0.0, 1.0], p=[0.35, 0.65])),
            1.0,
            float(rng.uniform(4.0, 22.0)),
            float(rng.uniform(0.65, 0.95)),
        ])
        labels.append("Suspicious Network C2")

    for _ in range(counts["Unusual Process Execution"]):
        rows.append([
            0.0,
            0.0,
            1.0,
            float(rng.choice([0.0, 1.0], p=[0.85, 0.15])),
            float(rng.uniform(0.1, 0.5)),
            float(rng.uniform(0.0, 0.8)),
            float(rng.uniform(0.0, 2.0)),
            0.0,
            0.0,
            float(rng.uniform(0.60, 0.98)),
            float(rng.choice([0.0, 1.0], p=[0.4, 0.6])),
            float(rng.choice([0.0, 1.0], p=[0.6, 0.4])),
            float(rng.uniform(2.0, 14.0)),
            float(rng.uniform(0.60, 0.92)),
        ])
        labels.append("Unusual Process Execution")

    for _ in range(counts["PortScan"]):
        rows.append([
            1.0,
            0.0,
            0.0,
            0.0,
            float(rng.uniform(0.45, 0.85)),
            float(rng.uniform(4.2, 8.0)),
            float(rng.uniform(5.0, 10.5)),
            float(rng.uniform(0.01, 0.8)),
            float(rng.uniform(2.0, 8.0)),
            0.0,
            float(rng.choice([0.0, 1.0], p=[0.5, 0.5])),
            float(rng.choice([0.0, 1.0], p=[0.2, 0.8])),
            float(rng.uniform(12.0, 50.0)),
            float(rng.uniform(0.50, 0.82)),
        ])
        labels.append("PortScan")

    df = pd.DataFrame(rows, columns=FEATURE_NAMES)
    # Add realistic feature overlap/noise and ~3% borderline samples so evaluation reflects non-trivial separation
    continuous_cols = [
        "dest_port_risk", "packet_rate_log", "byte_rate_log",
        "flow_duration_log", "syn_ack_ratio", "process_suspicion_score",
        "event_frequency_per_min", "rule_severity_weight",
    ]
    for col in continuous_cols:
        df[col] = np.clip(df[col] + rng.normal(0.0, 0.14, size=len(df)), 0.0, None)

    y_arr = np.array(labels)
    # Inject realistic borderline ambiguity on 3% of samples (e.g. noisy benign bursts vs low-intensity threats)
    border_idx = rng.choice(len(df), size=int(len(df) * 0.03), replace=False)
    for idx in border_idx:
        if y_arr[idx] == "Benign":
            df.loc[idx, "rule_severity_weight"] = float(rng.uniform(0.45, 0.70))
            df.loc[idx, "event_frequency_per_min"] = float(rng.uniform(7.0, 14.0))
            df.loc[idx, "dest_port_risk"] = float(rng.uniform(0.45, 0.72))
        else:
            df.loc[idx, "rule_severity_weight"] = float(rng.uniform(0.15, 0.35))
            df.loc[idx, "event_frequency_per_min"] = float(rng.uniform(1.5, 4.5))
            df.loc[idx, "failed_auth_count"] = float(rng.choice([0.0, 1.0, 2.0]))

    return df, y_arr


def train_and_evaluate(output_dir: Path) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    X, y = generate_labelled_dataset(n_samples=3200, seed=42)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Fit Isolation Forest strictly on Benign training samples to model normal baseline
    benign_mask_train = y_train == "Benign"
    iso_forest = IsolationForest(
        n_estimators=120,
        contamination=0.05,
        random_state=42,
    )
    iso_forest.fit(X_train_scaled[benign_mask_train])

    rf_clf = RandomForestClassifier(
        n_estimators=120,
        max_depth=10,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=1,
    )
    rf_clf.fit(X_train_scaled, y_train)

    # Held-out evaluation: Random Forest
    t0 = time.perf_counter()
    rf_preds = rf_clf.predict(X_test_scaled)
    rf_elapsed_ms = (time.perf_counter() - t0) * 1000.0
    rf_latency_ms = rf_elapsed_ms / max(len(X_test_scaled), 1)

    rf_accuracy = float(accuracy_score(y_test, rf_preds))
    rf_precision = float(precision_score(y_test, rf_preds, average="weighted", zero_division=0))
    rf_recall = float(recall_score(y_test, rf_preds, average="weighted", zero_division=0))
    rf_f1 = float(f1_score(y_test, rf_preds, average="weighted", zero_division=0))

    # Binary threat vs Benign rates for RF
    y_test_bin = (y_test != "Benign").astype(int)
    rf_preds_bin = (rf_preds != "Benign").astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test_bin, rf_preds_bin, labels=[0, 1]).ravel()
    rf_fpr = float(fp / max(fp + tn, 1))
    rf_fnr = float(fn / max(fn + tp, 1))

    # Held-out evaluation: Isolation Forest (anomaly = 1 when predict == -1)
    t1 = time.perf_counter()
    iso_raw_preds = iso_forest.predict(X_test_scaled)
    iso_elapsed_ms = (time.perf_counter() - t1) * 1000.0
    iso_latency_ms = iso_elapsed_ms / max(len(X_test_scaled), 1)

    iso_bin_preds = (iso_raw_preds == -1).astype(int)
    iso_precision = float(precision_score(y_test_bin, iso_bin_preds, zero_division=0))
    iso_recall = float(recall_score(y_test_bin, iso_bin_preds, zero_division=0))
    iso_f1 = float(f1_score(y_test_bin, iso_bin_preds, zero_division=0))
    i_tn, i_fp, i_fn, i_tp = confusion_matrix(y_test_bin, iso_bin_preds, labels=[0, 1]).ravel()
    iso_fpr = float(i_fp / max(i_fp + i_tn, 1))
    iso_fnr = float(i_fn / max(i_fn + i_tp, 1))

    cm_labels = list(rf_clf.classes_)
    cm = confusion_matrix(y_test, rf_preds, labels=cm_labels).tolist()

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "total_samples": int(len(X)),
            "train_samples": int(len(X_train)),
            "held_out_test_samples": int(len(X_test)),
            "features_count": len(FEATURE_NAMES),
            "feature_names": FEATURE_NAMES,
            "classes": cm_labels,
            "note": "Evaluated on held-out 30% stratified split; synthetic benchmark data tests pipeline mechanics and does not replace real enterprise telemetry validation.",
        },
        "random_forest": {
            "accuracy": round(rf_accuracy, 4),
            "precision": round(rf_precision, 4),
            "recall": round(rf_recall, 4),
            "f1_score": round(rf_f1, 4),
            "false_positive_rate": round(rf_fpr, 4),
            "false_negative_rate": round(rf_fnr, 4),
            "avg_detection_latency_ms": round(rf_latency_ms, 4),
            "confusion_matrix": {"labels": cm_labels, "matrix": cm},
        },
        "isolation_forest": {
            "precision": round(iso_precision, 4),
            "recall": round(iso_recall, 4),
            "f1_score": round(iso_f1, 4),
            "false_positive_rate": round(iso_fpr, 4),
            "false_negative_rate": round(iso_fnr, 4),
            "avg_detection_latency_ms": round(iso_latency_ms, 4),
        },
    }

    joblib.dump(scaler, output_dir / "scaler.joblib")
    joblib.dump(iso_forest, output_dir / "isolation_forest.joblib")
    joblib.dump(rf_clf, output_dir / "random_forest.joblib")
    (output_dir / "evaluation_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    from config import Config

    rep = train_and_evaluate(Config.CYBERPULSE_MODELS_DIR)
    print(json.dumps(rep, indent=2))
