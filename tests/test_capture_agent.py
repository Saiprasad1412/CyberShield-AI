import os
import threading
import time
import unittest
from unittest.mock import patch

from cybershield.capture_agent import CaptureManager, Interface
from cybershield.flows import sample_capture, _pcap_records, MAX_CAPTURE_BYTES, MAX_PACKETS

class CaptureManagerTests(unittest.TestCase):
    def test_consent_ownership_and_stop(self):
        entered = threading.Event()
        iface = Interface("test-adapter", "192.0.2.10")
        def offline_backend(adapter, stop, seconds, observe):
            for ts, packet, link in _pcap_records(sample_capture(), MAX_CAPTURE_BYTES, MAX_PACKETS):
                observe(ts, packet, link)
            entered.set()
            stop.wait(2)
        mgr = CaptureManager(offline_backend, lambda: ([iface], None))
        with self.assertRaises(ValueError):
            mgr.start("owner", iface.name, 15, False)
        with self.assertRaises(ValueError):
            mgr.start("owner", "unknown", 15, True)
        mgr.start("owner", iface.name, 15, True)
        self.assertTrue(entered.wait(2))
        self.assertEqual(mgr.snapshot("other")["phase"], "idle")
        self.assertEqual(mgr.snapshot("owner")["result"]["flow_count"], 2)
        self.assertFalse(mgr.stop("other"))
        self.assertTrue(mgr.stop("owner"))
        for _ in range(100):
            if mgr.snapshot("owner")["phase"] != "running":
                break
            time.sleep(.01)
        self.assertEqual(mgr.snapshot("owner")["phase"], "complete")

    def test_missing_driver_cannot_start(self):
        mgr = CaptureManager(lambda *_: None, lambda: ([], "Npcap unavailable"))
        with self.assertRaisesRegex(ValueError, "Npcap unavailable"):
            mgr.start("owner", "anything", 30, True)

class CaptureRouteTests(unittest.TestCase):
    def test_disabled_and_untrusted_origin(self):
        os.environ["CYBERSHIELD_DEMO"] = "1"
        os.environ["FLASK_SECRET_KEY"] = "unit-test-only-not-a-deployment-key"
        from app import app
        client = app.test_client()
        client.get("/demo", follow_redirects=True)
        with client.session_transaction() as s:
            token = s["scan_token"]
        with patch.dict(os.environ, {"CYBERSHIELD_LOCAL_CAPTURE": "0"}):
            self.assertEqual(client.get("/capture/status").status_code, 403)
        with patch.dict(os.environ, {"CYBERSHIELD_LOCAL_CAPTURE":"1","RENDER":"false"}):
            self.assertEqual(client.get("/capture/status").json["phase"], "idle")
            self.assertEqual(client.get("/capture/status", headers={"Host":"evil.example"}).status_code, 403)
            self.assertEqual(client.post("/capture/start", json={}, headers={"X-CSRF-Token":token,
                             "Origin":"https://evil.example"}).status_code, 403)
            self.assertEqual(client.post("/capture/start",json={}).status_code, 403)

if __name__ == "__main__":
    unittest.main()