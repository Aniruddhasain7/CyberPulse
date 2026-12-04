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
from security.normalizer import normalize_event  # noqa: E402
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
        eval_rep = status["evaluation"]
        self.assertIn("random_forest", eval_rep)
        self.assertIn("isolation_forest", eval_rep)
        self.assertGreater(eval_rep["random_forest"]["f1_score"], 0.85)
        self.assertGreater(eval_rep["isolation_forest"]["f1_score"], 0.80)

        norm = normalize_event({
            "source": "Network Flow",
            "event_type": "Outbound Beaconing / C2 Flow",
            "category": "Suspicious Network C2",
            "severity": "Critical",
            "source_ip": "10.0.0.15",
            "destination_ip": "198.51.100.42",
            "destination_port": 4444,
            "protocol": "TCP",
            "packet_rate": 500.0,
            "byte_rate": 120000.0,
            "duration": 5.0,
            "syn_count": 20,
            "ack_count": 5,
        }, mode="simulated")
        ml_out = analyze_event_ml(norm)
        self.assertIn("anomaly_score", ml_out)
        self.assertIn("ml_prediction", ml_out)
        self.assertGreater(len(ml_out["shap_explanation"]), 0)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
