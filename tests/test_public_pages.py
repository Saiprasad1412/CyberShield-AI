import os
import unittest
os.environ["CYBERSHIELD_DEMO"]="1"
os.environ["FLASK_SECRET_KEY"]="unit-test-only-not-a-deployment-key"
from app import app

class PublicPageTests(unittest.TestCase):
    def setUp(self):
        self.client=app.test_client()

    def test_public_pages_and_model_metrics(self):
        for path in ("/","/privacy","/model-lab"):
            r=self.client.get(path)
            self.assertEqual(r.status_code,200)
        lab=self.client.get("/model-lab")
        self.assertIn(b"65.9%",lab.data)
        self.assertIn(b"Research only",lab.data)

    def test_demo_registration_and_signout(self):
        self.assertEqual(self.client.post("/register",data={"username":"x","password":"x"}).status_code,403)
        self.client.get("/demo",follow_redirects=True)
        self.assertEqual(self.client.get("/logout").status_code,200)
        with self.client.session_transaction() as s:
            token=s["scan_token"]
            self.assertEqual(s["user"],"Demo visitor")
        self.assertEqual(self.client.post("/logout").status_code,403)
        self.assertEqual(self.client.post("/logout",data={"csrf_token":token}).status_code,302)
        self.assertEqual(self.client.get("/scan").status_code,302)

    def test_legacy_model_still_predicts_samples(self):
        from app import SAMPLES
        self.client.get("/demo",follow_redirects=True)
        with self.client.session_transaction() as s: token=s["scan_token"]
        self.assertEqual(self.client.post("/predict",data=SAMPLES["normal"]).status_code,403)
        normal=self.client.post("/predict",data={**SAMPLES["normal"],"csrf_token":token})
        attack=self.client.post("/predict",data={**SAMPLES["attack"],"csrf_token":token})
        self.assertIn(b"Normal Traffic",normal.data)
        self.assertIn(b"Attack Detected",attack.data)

if __name__=="__main__":
    unittest.main()