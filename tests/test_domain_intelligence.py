import os
import unittest
from unittest.mock import patch

from app import app
from domain_intelligence import inspect_domain


class DomainIntelligenceTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_requires_explicit_consent(self):
        res = inspect_domain({
            "domain": "example.com",
            "consent_granted": False,
        })
        self.assertEqual(res["dns_resolution_status"], "Lookup not performed")
        self.assertEqual(res["a_records"]["state"], "Lookup not performed")

    def test_rejects_html_injection_and_invalid_domain(self):
        res = inspect_domain({
            "domain": "<script>alert(1)</script>",
            "consent_granted": True,
        })
        self.assertFalse(res["valid_domain"])
        self.assertEqual(res["dns_resolution_status"], "Invalid domain format")

    @patch("domain_intelligence._query_google_dns")
    def test_mocked_dns_records_a_mx_spf_dmarc(self, mock_dns):
        def side_effect(name, rtype, timeout=4.0):
            if rtype == "A":
                return {"state": "Records found", "records": ["93.184.216.34"]}
            if rtype == "AAAA":
                return {"state": "Records found", "records": ["2606:2800:220:1:248:1893:25c8:1946"]}
            if rtype == "MX":
                return {"state": "Records found", "records": ["10 mail.example.com."]}
            if rtype == "TXT" and name.startswith("_dmarc."):
                return {"state": "Records found", "records": ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"']}
            if rtype == "TXT":
                return {"state": "Records found", "records": ['"v=spf1 include:_spf.example.com -all"']}
            return {"state": "Records not found", "records": []}

        mock_dns.side_effect = side_effect
        res = inspect_domain({"domain": "talent@example.com", "consent_granted": True})
        self.assertEqual(res["queried_domain"], "example.com")
        self.assertEqual(res["dns_resolution_status"], "Records found")
        self.assertIn("93.184.216.34", res["a_records"]["records"])
        self.assertIn("10 mail.example.com.", res["mx_records"]["records"])
        self.assertTrue(res["spf"]["present"])
        self.assertTrue(res["dmarc"]["present"])

    @patch("domain_intelligence._query_google_dns")
    def test_mocked_dns_timeout_and_nxdomain(self, mock_dns):
        mock_dns.return_value = {"state": "Timeout", "records": []}
        res_timeout = inspect_domain({"domain": "example.com", "consent_granted": True})
        self.assertEqual(res_timeout["dns_resolution_status"], "Timeout")

        mock_dns.return_value = {"state": "NXDOMAIN", "records": []}
        res_nx = inspect_domain({"domain": "nonexistent.invalid", "consent_granted": True})
        self.assertEqual(res_nx["dns_resolution_status"], "NXDOMAIN")

    @patch("domain_intelligence._query_google_dns")
    def test_domain_endpoint_mocked(self, mock_dns):
        mock_dns.return_value = {"state": "Records found", "records": ["1.2.3.4"]}
        resp = self.client.post("/api/verification/domain", json={
            "domain": "example.com",
            "consent_granted": True,
        })
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["queried_domain"], "example.com")

    @unittest.skipUnless(os.environ.get("RUN_LIVE_DNS_TEST") == "1", "Set RUN_LIVE_DNS_TEST=1 to run live network DNS check")
    def test_live_dns_lookup_example_com(self):
        res = inspect_domain({"domain": "example.com", "consent_granted": True})
        self.assertEqual(res["dns_resolution_status"], "Records found")


if __name__ == "__main__":
    unittest.main()
