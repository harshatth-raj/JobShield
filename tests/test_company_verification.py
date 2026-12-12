import unittest

from app import app
from company_verifier import verify_company_identity


class CompanyVerificationTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_exact_and_subdomain_company_domain_match(self):
        res_exact = verify_company_identity({
            "claimed_company_name": "Example Corp",
            "recruiter_email": "hr@example.com",
            "official_website": "https://www.example.com/careers",
        })
        self.assertEqual(res_exact["domain_classification"], "Domain match")

        res_sub = verify_company_identity({
            "claimed_company_name": "Example Corp",
            "recruiter_email": "talent@careers.example.com",
            "official_website": "https://example.com",
        })
        self.assertEqual(res_sub["domain_classification"], "Domain match")

    def test_company_domain_mismatch_and_lookalike(self):
        res_mismatch = verify_company_identity({
            "claimed_company_name": "Example Corp",
            "recruiter_email": "recruiter@staffingpartners.in",
            "official_website": "https://example.com",
        })
        self.assertEqual(res_mismatch["domain_classification"], "Domain mismatch")
        self.assertIn("third-party recruitment agencies", res_mismatch["explanation"].lower())

        res_lookalike = verify_company_identity({
            "claimed_company_name": "Example Corp",
            "recruiter_email": "hr@examp1e.com",
            "official_website": "https://example.com",
        })
        self.assertEqual(res_lookalike["domain_classification"], "Possible impersonation")

    def test_personal_recruiter_email_and_missing_official_domain(self):
        res_personal = verify_company_identity({
            "claimed_company_name": "Example Corp",
            "recruiter_email": "example.hr@gmail.com",
            "official_website": "https://example.com",
        })
        self.assertEqual(res_personal["domain_classification"], "Personal email provider")
        self.assertTrue(res_personal["is_personal_email"])

        res_unestablished = verify_company_identity({
            "claimed_company_name": "Example Corp",
            "recruiter_email": "hr@examplecorp.io",
            "official_website": "",
        })
        self.assertEqual(res_unestablished["domain_classification"], "Official domain not established")

    def test_company_endpoint(self):
        resp = self.client.post("/api/verification/company", json={
            "claimed_company_name": "Northstar Systems Inc.",
            "recruiter_email": "priya@northstarsystems.com",
            "official_website": "https://northstarsystems.com",
            "registration_manually_confirmed": True,
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["domain_classification"], "Domain match")
        self.assertEqual(data["registration_matrix_state"], "User-confirmed")


if __name__ == "__main__":
    unittest.main()
