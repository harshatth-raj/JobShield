import unittest

from app import app
from evidence_comparator import compare_evidence, parse_salary_range


class EvidenceComparisonTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_salary_normalization_indian_and_monthly_formats(self):
        lpa = parse_salary_range("4-6 LPA")
        self.assertTrue(lpa["parsed"])
        self.assertEqual(lpa["currency"], "INR")
        self.assertEqual(lpa["annual_min"], 400000.0)
        self.assertEqual(lpa["annual_max"], 600000.0)

        monthly = parse_salary_range("₹40,000 per month")
        self.assertTrue(monthly["parsed"])
        self.assertEqual(monthly["currency"], "INR")
        self.assertEqual(monthly["annual_min"], 480000.0)

        ambiguous = parse_salary_range("40,000")
        self.assertFalse(ambiguous["parsed"])

    def test_cross_source_mismatches_and_missing_fields(self):
        res = compare_evidence({
            "original_listing": {
                "company_name": "Example Technologies",
                "job_title": "Software Developer",
                "salary": "4-6 LPA",
                "location": "Bengaluru",
                "interview_process": "Three rounds",
                "payment_requirements": "None",
                "experience_requirement": "",
            },
            "received_offer": {
                "company_name": "Example Technologies",
                "job_title": "Software Engineer",
                "salary": "15 LPA",
                "location": "Remote",
                "interview_process": "No interview",
                "payment_requirements": "₹3,000 registration fee",
                "experience_requirement": "Fresher",
            },
        })
        by_key = {r["field_key"]: r for r in res["rows"]}
        self.assertEqual(by_key["company_name"]["status"], "Match")
        self.assertEqual(by_key["job_title"]["status"], "Similar")
        self.assertEqual(by_key["salary"]["status"], "Mismatch")
        self.assertEqual(by_key["interview_process"]["status"], "Mismatch")
        self.assertEqual(by_key["payment_requirements"]["status"], "Mismatch")
        # Missing fields must NOT be classified as Mismatch
        self.assertEqual(by_key["experience_requirement"]["status"], "Not available")

    def test_compare_endpoint(self):
        resp = self.client.post("/api/verification/compare", json={
            "original_listing": {"salary": "₹40,000 per month", "payment_requirements": "None"},
            "received_offer": {"salary": "4.8 LPA", "payment_requirements": "None"},
        })
        self.assertEqual(resp.status_code, 200)
        rows = {r["field_key"]: r for r in resp.get_json()["rows"]}
        self.assertEqual(rows["salary"]["status"], "Match")


if __name__ == "__main__":
    unittest.main()
