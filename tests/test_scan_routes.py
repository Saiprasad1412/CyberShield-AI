import io
import os
import unittest

os.environ["CYBERSHIELD_DEMO"] = "1"
os.environ["FLASK_SECRET_KEY"] = "unit-test-only-not-a-deployment-key"

from app import app
from cybershield.flows import sample_capture

class ScanRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def login(self):
        self.client.get("/demo", follow_redirects=True)
        with self.client.session_transaction() as session:
            return session["scan_token"]

    def test_requires_session(self):
        self.assertEqual(self.client.get("/scan").status_code, 302)

    def test_sample_has_measured_results_not_a_threat_verdict(self):
        token = self.login()
        response = self.client.post("/scan", data={"csrf_token": token, "method": "sample"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Synthetic offline sample", response.data)
        self.assertIn(b"192.0.2.10", response.data)
        self.assertIn(b"Insufficient evidence", response.data)
        self.assertNotIn(b"Attack Detected", response.data)

    def test_csrf_and_consent_required(self):
        token = self.login()
        self.assertEqual(self.client.post("/scan", data={"method": "sample"}).status_code, 400)
        self.assertEqual(self.client.post("/scan", data={"method": "sample", "csrf_token": "ผิด"}).status_code, 400)
        response = self.client.post("/scan", data={"csrf_token": token, "method": "pcap",
            "capture": (io.BytesIO(sample_capture()), "sample.pcap")})
        self.assertEqual(response.status_code, 400)

    def test_explicitly_authorized_upload(self):
        token = self.login()
        response = self.client.post("/scan", data={"csrf_token": token, "method": "pcap",
            "consent": "yes", "capture": (io.BytesIO(sample_capture()), "sample.pcap")})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"User-provided PCAP", response.data)

    def test_invalid_capture(self):
        token = self.login()
        response = self.client.post("/scan", data={"csrf_token": token, "method": "pcap",
            "consent": "yes", "capture": (io.BytesIO(b"invalid"), "bad.pcap")})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Unable to analyze capture", response.data)

    def test_retired_legacy_bookmark_redirect(self):
        self.login()
        self.assertEqual(self.client.get("/predict?sample=normal",follow_redirects=True).request.path, "/scan")
        self.assertEqual(self.client.get("/healthz").json["mode"], "demo")

if __name__ == "__main__":
    unittest.main()