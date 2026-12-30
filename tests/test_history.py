import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cybershield.flows import analyze_pcap, sample_capture
from cybershield.history import HistoryStore, csv_report, pdf_report

class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / ".test-cache")
        self.path = Path(self.tmp.name) / "isolated.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_owner_scope_and_aggregate_only(self):
        store = HistoryStore(self.path)
        result = analyze_pcap(sample_capture())
        id_ = store.save("owner", "Synthetic offline sample", result)
        self.assertIsNone(store.get("other", id_))
        self.assertEqual(store.list("other"), [])
        row = store.get("owner", id_)
        self.assertEqual(row["flows"], 2)
        self.assertNotIn("source_ip", row)
        self.assertNotIn("flows_data", row)
        self.assertTrue(pdf_report(row).read().startswith(b"%PDF"))
        self.assertIn("Synthetic offline sample", csv_report(row))
        self.assertFalse(store.delete("other", id_))
        self.assertTrue(store.delete("owner", id_))

    def test_opt_in_and_export(self):
        os.environ["CYBERSHIELD_DEMO"] = "1"
        os.environ["FLASK_SECRET_KEY"] = "unit-test-only-not-a-deployment-key"
        from app import app
        with patch.dict(os.environ, {"CYBERSHIELD_HISTORY_DB":str(self.path)}):
            c = app.test_client()
            c.get("/demo",follow_redirects=True)
            with c.session_transaction() as s:
                token = s["scan_token"]
                s["user"]="test-owner"
                s["account_id"]="test-owner-id"
            c.post("/scan", data={"method":"sample","csrf_token":token})
            self.assertIn(b"No saved summaries",c.get("/history").data)
            response = c.post("/scan",data={"method":"sample","csrf_token":token,"save_summary":"yes"})
            self.assertIn(b"Summary saved",response.data)
            page = c.get("/history")
            self.assertIn(b"Synthetic offline sample",page.data)
            import re
            id_ = re.search(rb"/history/([0-9a-f]{32})/pdf",page.data).group(1).decode()
            self.assertTrue(c.get(f"/history/{id_}/pdf").data.startswith(b"%PDF"))
            other = app.test_client();other.get("/demo",follow_redirects=True)
            with other.session_transaction() as s:
                s["user"]="test-other"
                s["account_id"]="test-other-id"
            self.assertEqual(other.get(f"/history/{id_}/pdf").status_code,404)
            self.assertEqual(c.post(f"/history/{id_}/delete").status_code,403)
            self.assertEqual(c.post(f"/history/{id_}/delete",data={"csrf_token":token}).status_code,302)
            self.assertEqual(c.get(f"/history/{id_}/pdf").status_code,404)

if __name__ == "__main__":
    unittest.main()