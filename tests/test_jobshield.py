import os
import tempfile
import unittest

# Configure isolated test database before importing app
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["JOBSHIELD_DB_PATH"] = _tmp_db.name

from app import app
from auth_db import init_db
from detector import SAMPLE_OFFERS, analyze_offer, redact_confidential_values


class JobShieldBackendTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        init_db()
        self.client = app.test_client()

    def test_home_route_and_security_headers(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("jobshield.", body)
        self.assertIn("Trust, but verify.", body)
        self.assertIn("theme-toggle", body)
        self.assertIn("open-login-btn", body)
        self.assertIn("open-register-btn", body)
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

    def test_health_endpoint(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["modules_active"], 7)
        self.assertFalse(data["external_network_calls"])

    def test_samples_endpoint(self):
        resp = self.client.get("/api/samples")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["count"], len(SAMPLE_OFFERS))
        self.assertGreaterEqual(len(data["samples"]), 3)

    def test_legitimate_offer_scores_low_risk(self):
        legit = next(s for s in SAMPLE_OFFERS if s["id"] == "sample-legitimate")
        resp = self.client.post("/api/analyze", json=legit)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["risk_level"], "low")
        self.assertEqual(data["risk_classification"], "Low Risk")
        self.assertLess(data["risk_score"], 30)
        self.assertEqual(data["indicator_count"], 0)
        self.assertFalse(data["sensitive_data_detected"])
        self.assertEqual(len(data["module_coverage"]), 7)
        self.assertEqual(data["email_domain"], "northstarsystems.com")
        self.assertEqual(data["url_host"], "careers.northstarsystems.com")

    def test_high_risk_offer_triggers_multiple_modules_and_caps_at_100(self):
        high = next(s for s in SAMPLE_OFFERS if s["id"] == "sample-high-risk")
        resp = self.client.post("/api/analyze", json=high)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["risk_level"], "high")
        self.assertEqual(data["risk_classification"], "High Risk")
        self.assertEqual(data["risk_score"], 100)
        self.assertGreater(data["raw_score"], 100)
        self.assertTrue(data["sensitive_data_detected"])
        self.assertGreaterEqual(data["indicator_count"], 6)
        self.assertTrue(len(data["message_highlights"]) >= 4)

    def test_sensitive_info_flag_even_when_score_under_60(self):
        result = analyze_offer({
            "company_name": "Acme Corp",
            "recruiter_email": "hr@acme.com",
            "website_url": "https://acme.com/careers",
            "message": "Please share your OTP verification code to confirm onboarding.",
        })
        self.assertEqual(result["risk_score"], 30)
        self.assertEqual(result["risk_level"], "medium")
        self.assertTrue(result["sensitive_data_detected"])
        self.assertTrue(any(r.startswith("CRITICAL:") for r in result["recommendations"]))

    def test_all_seven_modules_can_trigger_individually(self):
        r1 = analyze_offer({"message": "Pay a registration fee of $50 to proceed."})
        self.assertEqual(r1["findings"][0]["rule_id"], "JS-MOD-01")

        r2 = analyze_offer({"message": "Direct selection without interview on Telegram."})
        self.assertEqual(r2["findings"][0]["rule_id"], "JS-MOD-02")

        r3 = analyze_offer({
            "company_name": "Globex",
            "recruiter_email": "globex.hr@gmail.com",
            "website_url": "https://globex.com",
            "message": "Please reply with your resume.",
        })
        self.assertTrue(any(f["rule_id"] == "JS-MOD-03" for f in r3["findings"]))

        r4 = analyze_offer({"message": "Earn $500 daily with no experience required with high pay."})
        self.assertEqual(r4["findings"][0]["rule_id"], "JS-MOD-04")

        r5 = analyze_offer({"message": "Act fast, only 2 slots left and offer expires today."})
        self.assertEqual(r5["findings"][0]["rule_id"], "JS-MOD-05")

        r6 = analyze_offer({"message": "Send your bank account number and CVV immediately."})
        self.assertTrue(any(f["rule_id"] == "JS-MOD-06" for f in r6["findings"]))

        r7 = analyze_offer({"website_url": "http://192.168.1.50/hr-portal", "message": "Apply here."})
        self.assertEqual(r7["findings"][0]["rule_id"], "JS-MOD-07")

    def test_input_validation_rejects_empty_and_invalid(self):
        resp_empty = self.client.post("/api/analyze", json={"company_name": "Only Name"})
        self.assertEqual(resp_empty.status_code, 400)

        resp_bad_email = self.client.post("/api/analyze", json={
            "recruiter_email": "not-an-email",
            "message": "Hello world",
        })
        self.assertEqual(resp_bad_email.status_code, 400)

    def test_redaction_helper(self):
        sample = "My card is 4111-2222-3333-4444 and SSN 123-45-6789 and OTP is 987654"
        redacted = redact_confidential_values(sample)
        self.assertNotIn("4111-2222-3333-4444", redacted)
        self.assertNotIn("123-45-6789", redacted)
        self.assertNotIn("987654", redacted)

    def test_auth_register_login_and_investigation_sync(self):
        # Unauthenticated /api/auth/me
        me_guest = self.client.get("/api/auth/me").get_json()
        self.assertFalse(me_guest["authenticated"])

        # Reject weak password
        bad_reg = self.client.post("/api/auth/register", json={
            "full_name": "Test Analyst",
            "email": "analyst@example.com",
            "password": "short",
        })
        self.assertEqual(bad_reg.status_code, 400)

        # Register valid analyst
        reg = self.client.post("/api/auth/register", json={
            "full_name": "Priya Nair",
            "email": "priya@northstarsystems.com",
            "organization": "Northstar SecOps",
            "password": "StrongPassword123",
        })
        self.assertEqual(reg.status_code, 201)
        self.assertTrue(reg.get_json()["authenticated"])

        # Duplicate registration blocked
        dup = self.client.post("/api/auth/register", json={
            "full_name": "Priya Nair",
            "email": "priya@northstarsystems.com",
            "password": "StrongPassword123",
        })
        self.assertEqual(dup.status_code, 409)

        # Run analysis while authenticated -> persists non-sensitive summary
        high = next(s for s in SAMPLE_OFFERS if s["id"] == "sample-high-risk")
        res = self.client.post("/api/analyze", json={**high, "investigation_id": "JS—TEST99"})
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["persisted_to_account"])

        # List investigations
        inv_resp = self.client.get("/api/investigations")
        self.assertEqual(inv_resp.status_code, 200)
        invs = inv_resp.get_json()["investigations"]
        self.assertEqual(len(invs), 1)
        self.assertEqual(invs[0]["investigation_id"], "JS—TEST99")
        self.assertNotIn("message", invs[0])
        self.assertNotIn("recruiter_email", invs[0])

        # Logout and login again
        self.client.post("/api/auth/logout")
        self.assertFalse(self.client.get("/api/auth/me").get_json()["authenticated"])
        self.assertEqual(self.client.get("/api/investigations").status_code, 401)

        bad_login = self.client.post("/api/auth/login", json={
            "email": "priya@northstarsystems.com",
            "password": "WrongPassword",
        })
        self.assertEqual(bad_login.status_code, 401)

        good_login = self.client.post("/api/auth/login", json={
            "email": "priya@northstarsystems.com",
            "password": "StrongPassword123",
        })
        self.assertEqual(good_login.status_code, 200)

        # Delete investigation
        del_resp = self.client.delete("/api/investigations/JS—TEST99")
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(len(self.client.get("/api/investigations").get_json()["investigations"]), 0)


if __name__ == "__main__":
    unittest.main()
