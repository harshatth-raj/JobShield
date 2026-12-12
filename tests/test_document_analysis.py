import hashlib
import io
import unittest

from app import app
from document_analyzer import MAX_PDF_BYTES, analyze_pdf_document
from verification_routes import _build_minimal_demo_pdf_bytes


class DocumentAnalysisTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_pdf_extraction_and_sha256_fingerprint(self):
        pdf_bytes = _build_minimal_demo_pdf_bytes()
        expected_hash = hashlib.sha256(pdf_bytes).hexdigest()

        res = analyze_pdf_document(
            file_bytes=pdf_bytes,
            filename="offer.pdf",
            claimed_company="Zenith FinTech Solutions",
            compare_fingerprint=expected_hash,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["text_extracted"])
        self.assertEqual(res["sha256"], expected_hash)
        self.assertEqual(res["fingerprint_comparison"]["status"], "Fingerprints match")
        self.assertGreaterEqual(res["fraud_assessment"]["risk_score"], 60)
        self.assertGreaterEqual(len(res["embedded_urls"]), 1)

        res_diff = analyze_pdf_document(
            file_bytes=pdf_bytes,
            filename="offer.pdf",
            compare_fingerprint="0" * 64,
        )
        self.assertEqual(res_diff["fingerprint_comparison"]["status"], "Fingerprints differ")

    def test_invalid_and_oversized_pdf_rejected(self):
        res_invalid = analyze_pdf_document(b"<html><script>alert(1)</script></html>", "fake.pdf")
        self.assertFalse(res_invalid["ok"])
        self.assertIn("Invalid PDF", res_invalid["error"])

        res_big = analyze_pdf_document(b"%PDF-1.4\n" + b"0" * (MAX_PDF_BYTES + 10), "huge.pdf")
        self.assertFalse(res_big["ok"])
        self.assertIn("5 MB", res_big["error"])

    def test_document_upload_endpoint_and_sample_pdf(self):
        pdf_bytes = _build_minimal_demo_pdf_bytes()
        resp = self.client.post(
            "/api/verification/document",
            data={
                "claimed_company": "Zenith FinTech",
                "pdf_file": (io.BytesIO(pdf_bytes), "test-offer.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["verification_matrix"]), 19)

        demo_resp = self.client.post("/api/verification/sample-pdf", json={})
        self.assertEqual(demo_resp.status_code, 200)
        self.assertTrue(demo_resp.get_json()["is_demonstration_sample"])

        samples_resp = self.client.get("/api/verification/samples")
        self.assertEqual(samples_resp.status_code, 200)
        self.assertEqual(len(samples_resp.get_json()["samples"]), 7)


if __name__ == "__main__":
    unittest.main()
