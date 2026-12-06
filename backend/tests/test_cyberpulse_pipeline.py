import os
import sys
import tempfile
import unittest
from pathlib import Path

# Point CYBERPULSE_DB_PATH to an isolated temp SQLite file before importing backend modules
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["CYBERPULSE_DB_PATH"] = str(Path(_TMP_DIR.name) / "test_cyberpulse.db")

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402

from app import create_app  # noqa: E402
from database.connection import SessionLocal, engine, init_db  # noqa: E402
from detection.ml_engine import analyze_event_ml, get_cyberpulse_ml_status  # noqa: E402
from security.pipeline import normalize_event  # noqa: E402
from security.remediation import execute_remediation, validate_remediation_target  # noqa: E402
from security.risk_engine import calculate_contextual_risk, get_risk_band  # noqa: E402


class TestCyberPulsePipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.app = create_app()
        cls.client = TestClient(cls.app)

    @classmethod
    def tearDownClass(cls):
        engine.dispose()
        try:
            _TMP_DIR.cleanup()
        except Exception:
            pass

    def test_01_normalization_preserves_mode_and_fields(self):
        live_raw = {
            "source": "Windows Event Log (Security)",
            "event_type": "Failed Authentication (4625)",
            "severity": "High",
            "source_ip": "198.51.100.24",
            "destination_port": 3389,
            "event_code": "4625",
            "details": "Logon failure",
        }
        norm_live = normalize_event(live_raw, mode="live")
        self.assertEqual(norm_live["mode"], "live")
        self.assertEqual(norm_live["data_label"], "Live / collected")
        self.assertEqual(norm_live["source_ip"], "198.51.100.24")

        sim_raw = dict(live_raw)
        norm_sim = normalize_event(sim_raw, mode="simulated", scenario_name="Repeated Authentication Failures")
        self.assertEqual(norm_sim["mode"], "simulated")
        self.assertEqual(norm_sim["data_label"], "Simulated / test")
        self.assertEqual(norm_sim["scenario_name"], "Repeated Authentication Failures")

    def test_02_ml_models_and_shap_explanations(self):
        status = get_cyberpulse_ml_status()
        self.assertTrue(status["isolation_forest_loaded"])
        self.assertTrue(status["random_forest_loaded"])
        self.assertEqual(len(status["features"]), 70)
        self.assertEqual(len(status["classes"]), 12)
        for cls in status["classes"]:
            self.assertNotIn("\ufffd", cls)

        # PortScan flow telemetry should produce 70 features, SHAP explanations, and PortScan prediction
        norm_ps = normalize_event({
            "source": "Network Flow (Scapy)",
            "event_type": "Network Connection",
            "category": "Network Activity",
            "severity": "Low",
            "source_ip": "198.51.100.42",
            "destination_ip": "10.0.0.15",
            "destination_port": 22,
            "protocol": "TCP",
            "flow_telemetry": {
                "destination_port": 22,
                "protocol": "TCP",
                "duration": 0.00005,
                "fwd_lengths": [2],
                "bwd_lengths": [6],
                "fwd_times": [1000.0],
                "bwd_times": [1000.00005],
                "all_times": [1000.0, 1000.00005],
                "flags": {"fin": 0, "syn": 0, "rst": 0, "psh": 1, "ack": 1, "urg": 0, "cwe": 0, "ece": 0},
                "fwd_psh": 0,
                "fwd_urg": 0,
                "fwd_header_len": 24,
                "bwd_header_len": 20,
                "init_fwd_win": 1024,
                "init_bwd_win": 0,
                "act_data_pkt_fwd": 0,
                "min_seg_size_forward": 24,
            },
        }, mode="simulated")
        ml_out = analyze_event_ml(norm_ps)
        self.assertEqual(len(ml_out["features"]), 70)
        self.assertIn("anomaly_score", ml_out)
        self.assertEqual(ml_out["ml_prediction"], "PortScan")
        self.assertGreater(len(ml_out["shap_explanation"]), 0)
        for cls_name in ml_out["rf_probabilities"]:
            self.assertNotIn("\ufffd", cls_name)

        # Normal HTTPS flow should classify as Benign
        norm_benign = normalize_event({
            "source": "Network Flow (Scapy)",
            "event_type": "Network Connection",
            "category": "Network Activity",
            "severity": "Low",
            "source_ip": "10.0.0.15",
            "destination_ip": "93.184.216.34",
            "destination_port": 443,
            "protocol": "TCP",
            "flow_telemetry": {
                "destination_port": 443,
                "protocol": "TCP",
                "duration": 2.0,
                "fwd_lengths": [60, 517, 60, 60, 60],
                "bwd_lengths": [60, 1460, 1460, 600, 60],
                "fwd_times": [1000.0, 1000.1, 1000.5, 1001.0, 1001.8],
                "bwd_times": [1000.05, 1000.15, 1000.55, 1001.05, 1002.0],
                "all_times": [1000.0, 1000.05, 1000.1, 1000.15, 1000.5, 1000.55, 1001.0, 1001.05, 1001.8, 1002.0],
                "flags": {"fin": 0, "syn": 0, "rst": 0, "psh": 1, "ack": 1, "urg": 0, "cwe": 0, "ece": 0},
                "fwd_psh": 0,
                "fwd_urg": 0,
                "fwd_header_len": 100,
                "bwd_header_len": 100,
                "init_fwd_win": 8192,
                "init_bwd_win": 65535,
                "act_data_pkt_fwd": 1,
                "min_seg_size_forward": 20,
            },
        }, mode="live")
        ml_benign = analyze_event_ml(norm_benign)
        self.assertEqual(ml_benign["ml_prediction"], "Benign")

    def test_03_contextual_risk_scoring_and_bands(self):
        res_low = calculate_contextual_risk("Low", 0.3, 0.1, "Low", 0, 1, [])
        self.assertLessEqual(res_low["risk_score"], 29.0)
        self.assertEqual(get_risk_band(res_low["risk_score"]), "Monitor and log")

        res_high = calculate_contextual_risk("Critical", 0.95, 0.85, "Critical", 2, 6, ["s1", "s2", "s3", "s4"])
        self.assertGreaterEqual(res_high["risk_score"], 90.0)
        self.assertIn("Critical containment", res_high["risk_band"])

    def test_04_target_validation_protects_critical_ips(self):
        ok_loop, _ = validate_remediation_target("127.0.0.1", 80, allow_loopback_test_port=False)
        self.assertFalse(ok_loop)

        ok_gw, _ = validate_remediation_target("192.168.1.1", 443)
        self.assertFalse(ok_gw)

        ok_testnet, _ = validate_remediation_target("198.51.100.42", 4444)
        self.assertTrue(ok_testnet)

    def test_05_demo_simulator_correlation_remediation_and_verifications(self):
        with self.client as client:
            r_health = client.get("/api/health")
            self.assertEqual(r_health.status_code, 200)

            # Run combined incident in Demo Simulator Mode
            r_lab = client.post("/api/simulator/run", json={
                "scenario": "combined_incident",
                "target_ip": "198.51.100.42",
                "target_port": 4444,
                "event_count": 4,
            })
            self.assertEqual(r_lab.status_code, 200)
            lab_data = r_lab.json()
            self.assertEqual(lab_data["mode"], "simulated")
            self.assertEqual(lab_data["data_label"], "Simulated / test")
            self.assertGreaterEqual(len(lab_data["incidents"]), 1)

            inc = lab_data["incidents"][0]
            inc_id = inc["id"]
            self.assertGreaterEqual(inc["event_count"], 4)
            self.assertGreaterEqual(len(inc["progression_stages"]), 3)
            self.assertGreaterEqual(len(inc["remediations"]), 1)

            rem_id = inc["remediations"][0]["id"]

            # Execution MUST fail without approval
            r_unapproved = client.post(f"/api/remediations/{rem_id}/execute", json={"use_test_harness": True})
            self.assertEqual(r_unapproved.status_code, 403)

            # Approve
            r_app = client.post(f"/api/remediations/{rem_id}/approve", json={"approved": True, "actor": "tester"})
            self.assertEqual(r_app.status_code, 200)
            self.assertEqual(r_app.json()["remediation"]["approval_status"], "Approved")

            # Execute via Safe Demo Test
            r_exec = client.post(f"/api/remediations/{rem_id}/execute", json={"use_test_harness": True, "actor": "tester"})
            self.assertEqual(r_exec.status_code, 200)
            self.assertEqual(r_exec.json()["remediation"]["execution_status"], "Executed (Safe Demo Test)")
            self.assertTrue(r_exec.json()["remediation"]["rule_verified_active"])

            # Verify Case 1: Reduced activity -> Contained
            r_ver_ok = client.post(f"/api/incidents/{inc_id}/verify", json={
                "remediation_action_id": rem_id,
                "simulate_outcome": "auto",
                "measurement_window_sec": 5,
            })
            self.assertEqual(r_ver_ok.status_code, 200)
            ver_ok = r_ver_ok.json()["verification"]
            self.assertEqual(ver_ok["outcome"], "Contained")
            self.assertTrue(ver_ok["criteria_met"])
            self.assertGreaterEqual(ver_ok["reduction_percent"], 60.0)

            # Verify Case 2: Continuing activity -> Escalated
            r_ver_fail = client.post(f"/api/incidents/{inc_id}/verify", json={
                "remediation_action_id": rem_id,
                "simulate_outcome": "continuing",
                "measurement_window_sec": 5,
            })
            self.assertEqual(r_ver_fail.status_code, 200)
            ver_fail = r_ver_fail.json()["verification"]
            self.assertEqual(ver_fail["outcome"], "Escalated")
            self.assertFalse(ver_fail["criteria_met"])

            # Rollback
            r_rb = client.post(f"/api/remediations/{rem_id}/rollback")
            self.assertEqual(r_rb.status_code, 200)
            self.assertEqual(r_rb.json()["remediation"]["rollback_status"], "Rolled Back")

            # Reports export JSON / CSV / HTML
            for fmt in ("json", "csv", "html"):
                r_exp = client.get(f"/api/reports/export?format={fmt}")
                self.assertEqual(r_exp.status_code, 200)
                self.assertGreater(len(r_exp.text), 50)

    def test_06_live_firewall_uses_netsecurity_and_handles_uac_cancel(self):
        from unittest.mock import patch
        from models import RemediationAction

        db = SessionLocal()
        try:
            rem = db.query(RemediationAction).order_by(RemediationAction.id.desc()).first()
            self.assertIsNotNone(rem)
            rem.approval_status = "Approved"
            db.commit()

            with patch("security.remediation._run_powershell_firewall", return_value=(1223, "cancelled")), \
                 patch("security.remediation.check_windows_firewall_rule_exists", return_value=(False, "not found")):
                updated = execute_remediation(db, rem.id, use_test_harness=False, actor="tester")
                self.assertEqual(updated.execution_status, "Failed")
                self.assertIn("UAC", updated.execution_output)
                self.assertIn("New-NetFirewallRule", updated.command_executed)

            with patch("security.remediation._run_powershell_firewall", return_value=(0, "")), \
                 patch("security.remediation.check_windows_firewall_rule_exists", return_value=(True, "active")):
                updated_ok = execute_remediation(db, rem.id, use_test_harness=False, actor="tester")
                self.assertEqual(updated_ok.execution_status, "Executed (Live Firewall)")
                self.assertTrue(updated_ok.rule_verified_active)
        finally:
            db.close()

    def test_07_flow_builder_extracts_70_cicids_features(self):
        from scapy.layers.inet import IP, TCP
        from capture.flow_builder import FlowBuilder
        from detection.ml_engine import extract_cicids_features_from_flow

        fb = FlowBuilder(idle_timeout=5)
        pkt1 = IP(src="10.0.0.15", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S", window=8192)
        pkt1.time = 1000.0
        pkt2 = IP(src="93.184.216.34", dst="10.0.0.15") / TCP(sport=443, dport=51234, flags="SA", window=65535)
        pkt2.time = 1000.05
        pkt3 = IP(src="10.0.0.15", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="PA", window=8192) / b"GET / HTTP/1.1\r\n"
        pkt3.time = 1000.1

        fb.add_packet(pkt1)
        fb.add_packet(pkt2)
        fb.add_packet(pkt3)
        flows = fb.flush_all()
        self.assertEqual(len(flows), 1)
        flow = flows[0]
        flow["duration"] = flow["last_seen"] - flow["first_seen"]

        feats = extract_cicids_features_from_flow(flow)
        self.assertEqual(len(feats), 70)
        self.assertEqual(feats["Destination Port"], 443.0)
        self.assertEqual(feats["Total Fwd Packets"], 2.0)
        self.assertEqual(feats["Total Backward Packets"], 1.0)
        self.assertEqual(feats["act_data_pkt_fwd"], 1.0)
        self.assertEqual(feats["Init_Win_bytes_forward"], 8192.0)
        self.assertEqual(feats["Init_Win_bytes_backward"], 65535.0)
        self.assertEqual(feats["SYN Flag Count"], 1.0)
        self.assertEqual(feats["ACK Flag Count"], 1.0)
        self.assertEqual(feats["PSH Flag Count"], 1.0)

    def test_08_model_api_and_cicids_simulator_scenarios(self):
        from models import TrafficFlow

        tf = TrafficFlow(source_ip="10.0.0.1", destination_ip="10.0.0.2", protocol="TCP", prediction="Benign", urg_count=1, cwe_count=1, ece_count=1)
        tf_dict = tf.to_dict()
        self.assertEqual(set(tf_dict["tcp_flags"].keys()), {"syn", "ack", "fin", "rst", "psh", "urg", "cwe", "ece"})

        with self.client as client:
            r_model = client.get("/api/model")
            self.assertEqual(r_model.status_code, 200)
            mdata = r_model.json()
            self.assertEqual(mdata["dataset"], "CIC-IDS2017")
            self.assertEqual(mdata["input_features"], 70)
            self.assertEqual(len(mdata["classes"]), 12)
            self.assertEqual(mdata["ml_pipeline"]["rf_max_depth"], 12)

            r_sc = client.get("/api/simulator/scenarios")
            self.assertEqual(r_sc.status_code, 200)
            self.assertEqual(len(r_sc.json()["scenarios"]), 8)

            expected = [
                ("portscan_probe", "PortScan"),
                ("dos_hulk_flood", "DoS Hulk"),
                ("ssh_patator", "SSH-Patator"),
                ("ftp_patator", "FTP-Patator"),
            ]
            for sc_id, expected_pred in expected:
                res = client.post("/api/simulator/run", json={
                    "scenario": sc_id,
                    "target_ip": "198.51.100.42",
                    "event_count": 3,
                })
                self.assertEqual(res.status_code, 200)
                data = res.json()
                self.assertEqual(data["events"][0]["ml_prediction"], expected_pred)
                self.assertGreaterEqual(len(data["incidents"]), 1)

    def test_09_popup_notification_settings_persistence_and_reset(self):
        with self.client as client:
            res_get = client.get("/api/settings")
            self.assertEqual(res_get.status_code, 200)
            defaults = res_get.json()["settings"]
            self.assertTrue(defaults["popupNotificationsEnabled"])
            self.assertFalse(defaults["desktopNotificationsEnabled"])
            self.assertEqual(defaults["notificationMinRiskScore"], 0)
            self.assertEqual(defaults["popupAutoDismissSec"], 8)
            self.assertFalse(defaults["soundAlertsEnabled"])

            res_put = client.put("/api/settings", json={
                "popupNotificationsEnabled": False,
                "desktopNotificationsEnabled": True,
                "notificationMinRiskScore": 60,
                "popupAutoDismissSec": 15,
                "soundAlertsEnabled": True,
            })
            self.assertEqual(res_put.status_code, 200)
            updated = res_put.json()["settings"]
            self.assertFalse(updated["popupNotificationsEnabled"])
            self.assertTrue(updated["desktopNotificationsEnabled"])
            self.assertEqual(updated["notificationMinRiskScore"], 60)
            self.assertEqual(updated["popupAutoDismissSec"], 15)
            self.assertTrue(updated["soundAlertsEnabled"])

            res_invalid = client.put("/api/settings", json={"notificationMinRiskScore": 150})
            self.assertEqual(res_invalid.status_code, 422)

            res_reset = client.post("/api/settings/reset")
            self.assertEqual(res_reset.status_code, 200)
            reset_vals = res_reset.json()["settings"]
            self.assertTrue(reset_vals["popupNotificationsEnabled"])
            self.assertFalse(reset_vals["desktopNotificationsEnabled"])
            self.assertEqual(reset_vals["notificationMinRiskScore"], 0)
            self.assertEqual(reset_vals["popupAutoDismissSec"], 8)
            self.assertFalse(reset_vals["soundAlertsEnabled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
