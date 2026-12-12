import unittest

from app import app
from platform_verifier import verify_platform


class PlatformVerificationTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_valid_naukri_domain_matches_and_never_auto_verifies_listing(self):
        res = verify_platform({
            "source_platform": "naukri",
            "listing_url": "https://www.naukri.com/job-listings-software-developer-apex-120825009412",
            "company_name": "Apex Technologies",
        })
        self.assertEqual(res["detected_platform_key"], "naukri")
        self.assertEqual(res["actual_hostname"], "www.naukri.com")
        self.assertEqual(res["job_listing_id"], "120825009412")
        self.assertFalse(res["listing_authenticity_proven"])
        self.assertTrue(res["provenance"]["platform_domain_matched"])
        self.assertTrue(res["provenance"]["manual_verification_required"])
        self.assertNotIn("Naukri Verified", res["platform_domain_status"])
        self.assertEqual(
            res["listing_availability_status"],
            "Platform domain recognized. Original listing details require independent verification.",
        )

    def test_fake_naukri_lookalike_and_subdomain_trick(self):
        res_sub = verify_platform({
            "source_platform": "naukri",
            "listing_url": "https://naukri.com.example.net/jobs/12345",
        })
        self.assertIsNone(res_sub["detected_platform_key"])
        self.assertEqual(res_sub["actual_hostname"], "naukri.com.example.net")
        self.assertTrue(any(f["code"] == "PLAT-IMPERSONATION" for f in res_sub["security_findings"]))

        res_hyp = verify_platform({
            "source_platform": "naukri",
            "listing_url": "http://naukri-careers.example/apply",
        })
        self.assertIsNone(res_hyp["detected_platform_key"])
        self.assertTrue(any(f["code"] == "PLAT-IMPERSONATION" for f in res_hyp["security_findings"]))
        self.assertTrue(any(f["code"] == "PLAT-NO-HTTPS" for f in res_hyp["security_findings"]))

    def test_valid_linkedin_domain_extracts_id(self):
        res = verify_platform({
            "source_platform": "linkedin",
            "listing_url": "https://www.linkedin.com/jobs/view/3984120541/?trk=public_jobs",
        })
        self.assertEqual(res["detected_platform_key"], "linkedin")
        self.assertEqual(res["job_listing_id"], "3984120541")
        self.assertEqual(res["verification_state"], "Match")

    def test_malformed_and_unsafe_urls(self):
        res_bad = verify_platform({"source_platform": "other", "listing_url": "not_a_domain"})
        self.assertTrue(any(f["code"] == "PLAT-MALFORMED" for f in res_bad["security_findings"]))

        res_js = verify_platform({"source_platform": "other", "listing_url": "javascript:alert(1)"})
        self.assertTrue(any(f["code"] == "PLAT-BAD-SCHEME" for f in res_js["security_findings"]))

    def test_embedded_url_username(self):
        res = verify_platform({
            "source_platform": "naukri",
            "listing_url": "https://naukri.com@example.net/login",
        })
        self.assertEqual(res["actual_hostname"], "example.net")
        self.assertIsNone(res["detected_platform_key"])
        self.assertTrue(any(f["code"] == "PLAT-EMBEDDED-USER" for f in res["security_findings"]))

    def test_platform_endpoint(self):
        resp = self.client.post("/api/verification/platform", json={
            "source_platform": "linkedin",
            "listing_url": "https://www.linkedin.com/jobs/view/3984120541",
            "company_name": "Northstar Systems Inc.",
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("dual_assessment", data)
        self.assertEqual(len(data["verification_matrix"]), 19)


if __name__ == "__main__":
    unittest.main()
