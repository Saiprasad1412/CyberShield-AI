import os
import unittest
from unittest.mock import patch
os.environ["CYBERSHIELD_DEMO"]="1"
os.environ["FLASK_SECRET_KEY"]="unit-test-only-not-a-deployment-key"
from app import app
class BrowserDiagnosticsTests(unittest.TestCase):
    def test_probe_public_and_uncached(self):
        response=app.test_client().get("/diagnostic-probe")
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json,{"probe":"cybershield-browser-v1"})
        self.assertIn("no-store",response.headers["Cache-Control"])
    def test_browser_primary_no_driver_calls(self):
        with patch.dict(os.environ,{"CYBERSHIELD_LOCAL_CAPTURE":"1"}):
            with patch("app.available_interfaces",side_effect=AssertionError("driver must not be queried")):
                response=app.test_client().get("/demo",follow_redirects=True)
                self.assertEqual(response.status_code,200)
                self.assertIn(b"Start browser check",response.data)
                self.assertIn(b"browser-check.js",response.data)
                for id in ("browser-reach-percent","browser-delta","reach-spark","response-spark","probe-chart","workspace-search","monitor-status"):
                    self.assertIn(f'id="{id}"'.encode(),response.data)
                self.assertNotIn(b"Npcap",response.data)
                self.assertNotIn(b"live-form",response.data)
if __name__=="__main__": unittest.main()
