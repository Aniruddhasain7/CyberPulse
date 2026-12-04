from sqlalchemy.orm import Session

from detection.ml_engine import analyze_event_ml
from models import Incident, NormalizedEvent
from security.correlator import correlate_and_score_event
from security.normalizer import normalize_event


def process_raw_event(
    db: Session,
    raw_event: dict,
    mode: str = "live",
    scenario_name: str | None = None,
    traffic_flow_id: int | None = None,
    onnx_prediction: str | None = None,
    onnx_confidence: float | None = None,
) -> tuple[NormalizedEvent, Incident | None]:
    """
    Unified CyberPulse AI pipeline used identically by both Live Mode and Demo/Testing Lab Mode:
    Raw Event -> Normalization -> ML Analysis (Isolation Forest + Random Forest + TreeSHAP) ->
    Database Persistence -> Correlation & Deduplication -> Incident Reconstruction ->
    Contextual Risk Scoring -> Response Recommendation.
    """
    norm = normalize_event(raw_event, mode=mode, scenario_name=scenario_name)

    ml_out = analyze_event_ml(
        norm,
        onnx_prediction=onnx_prediction,
        onnx_confidence=onnx_confidence,
    )

    event_row = NormalizedEvent(
        external_event_id=norm["external_event_id"],
        timestamp=norm["timestamp"],
        host=norm["host"],
        source=norm["source"],
        event_type=norm["event_type"],
        category=norm["category"],
        severity=norm["severity"],
        mode=norm["mode"],
        data_label=norm["data_label"],
        scenario_name=norm["scenario_name"],
        source_ip=norm["source_ip"],
        destination_ip=norm["destination_ip"],
        source_port=norm["source_port"],
        destination_port=norm["destination_port"],
        protocol=norm["protocol"],
        process_name=norm["process_name"],
        username=norm["username"],
        event_code=norm["event_code"],
        details=norm["details"],
        raw_data_json=norm["raw_data"],
        features_json=ml_out["features"],
        anomaly_score=ml_out["anomaly_score"],
        is_anomaly=ml_out["is_anomaly"],
        ml_prediction=ml_out["ml_prediction"],
        ml_confidence=ml_out["ml_confidence"],
        shap_explanation_json=ml_out["shap_explanation"],
        traffic_flow_id=traffic_flow_id,
    )
    db.add(event_row)
    db.flush()

    incident = correlate_and_score_event(db, event_row)
    db.commit()
    db.refresh(event_row)
    if incident:
        db.refresh(incident)

    return event_row, incident
