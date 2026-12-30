import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
os.environ["CYBERSHIELD_DEMO"]="1"
os.environ["FLASK_SECRET_KEY"]="unit-test-only-not-a-deployment-key"
from app import app, auth_attempts
from cybershield.accounts import AccountStore
from cybershield.browser_history import BrowserHistory, summary

class AccountHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=Path(self.tmp.name)
        self.config=patch.dict(os.environ,{"CYBERSHIELD_ACCOUNT_DB":str(self.db/"accounts.sqlite"),"CYBERSHIELD_HISTORY_DB":str(self.db/"history.sqlite"),"CYBERSHIELD_MONGO_URI":"","RENDER":"false"})
        self.config.start();auth_attempts.clear()
    def tearDown(self):
        self.config.stop();self.tmp.cleanup();auth_attempts.clear()
    def token(self,client):
        with client.session_transaction() as s:return s["scan_token"]
    def create_login(self,client,name):
        client.get("/register")
        data={"username":name,"password":"localtest-1234","confirm_password":"localtest-1234","csrf_token":self.token(client)}
        self.assertEqual(client.post("/register",data=data).status_code,302)
        client.get("/login")
        data["csrf_token"]=self.token(client)
        self.assertEqual(client.post("/login",data=data,follow_redirects=True).request.path,"/scan")
    def test_guest_history_and_account_isolation_and_idempotency(self):
        guest=app.test_client()
        demo=guest.get("/demo",follow_redirects=True)
        self.assertIn(b'aria-label="Sign in"',demo.data)
        self.assertNotIn(b'aria-label="Sign out"',demo.data)
        self.assertIn(b'Your private scan history',guest.get("/history").data)
        payload={"request_id":"a"*32,"samples":[{"ok":True,"ms":15}]*4,"transport":"HTTPS"}
        self.assertEqual(guest.post("/history/browser/save",json=payload).status_code,403)
        first=app.test_client();second=app.test_client()
        self.create_login(first,"sample_first")
        first_scan=first.get("/scan")
        self.assertIn(b'id="save-browser-check"',first_scan.data)
        self.assertIn(b'aria-label="Sign out"',first_scan.data)
        self.assertEqual(first.post("/history/browser/save",json=payload).status_code,403)
        headers={"X-CSRF-Token":self.token(first)}
        saved=first.post("/history/browser/save",json=payload,headers=headers)
        self.assertEqual(saved.status_code,200);ref=saved.json["id"]
        self.assertEqual(first.post("/history/browser/save",json=payload,headers=headers).json["id"],ref)
        self.assertEqual(first.get("/history").data.count(b"Normal connection"),1)
        self.assertEqual(first.get("/history/browser/"+ref+"/json").status_code,200)
        self.create_login(second,"sample_second")
        self.assertNotIn(b"Normal connection",second.get("/history").data)
        self.assertEqual(second.get("/history/browser/"+ref+"/json").status_code,404)
        self.assertEqual(second.post("/history/browser/"+ref+"/delete",data={"csrf_token":self.token(second)}).status_code,404)
        self.assertEqual(first.post("/logout",data={"csrf_token":self.token(first)}).status_code,302)
        first.get("/login")
        self.assertEqual(first.post("/login",data={"username":"sample_first","password":"localtest-1234","confirm_password":"localtest-1234","csrf_token":self.token(first)}).status_code,302)
        self.assertIn(b"Normal connection",first.get("/history").data)
        self.assertEqual(first.post("/history/browser/"+ref+"/delete",data={"csrf_token":self.token(first)}).status_code,302)
        self.assertNotIn(b"Normal connection",first.get("/history").data)
    def test_unique_account_and_hashed_password(self):
        c=app.test_client();self.create_login(c,"sample_user")
        row=AccountStore(self.db/"accounts.sqlite").get("SAMPLE_USER")
        self.assertNotEqual(row["password"],"localtest-1234")
        self.assertFalse(AccountStore(self.db/"accounts.sqlite").create("SAMPLE_USER","otherhash"))
    def test_split_cloud_secrets_encode_special_characters(self):
        from cybershield.accounts import mongo_uri
        with patch.dict(os.environ,{"CYBERSHIELD_MONGO_URI":"","CYBERSHIELD_MONGO_HOST":"example.mongodb.net","CYBERSHIELD_MONGO_USER":"app_user","CYBERSHIELD_MONGO_PASSWORD":"a@b:/?%"},clear=False):
            from urllib.parse import urlsplit
            parsed = urlsplit(mongo_uri())
            self.assertEqual(parsed.scheme, "mongodb+srv")
            self.assertEqual(parsed.username, "app_user")
            self.assertEqual(parsed.password, "a%40b%3A%2F%3F%25")
            self.assertEqual(parsed.hostname, "example.mongodb.net")
            self.assertEqual(parsed.query, "retryWrites=true&w=majority&authSource=admin")
        with patch.dict(os.environ,{"CYBERSHIELD_MONGO_URI":"","CYBERSHIELD_MONGO_HOST":"invalid.example","CYBERSHIELD_MONGO_USER":"app_user","CYBERSHIELD_MONGO_PASSWORD":"dummy"},clear=False):
            self.assertIsNone(mongo_uri())
    def test_summary_rejects_invalid_and_flags_failed_probe(self):
        self.assertRaises(ValueError,summary,[{"ok":True,"ms":-2}]*4,"HTTPS")
        self.assertEqual(summary([{"ok":False,"ms":4000}]*4,"HTTPS")["label"],"Suspicious connection signal")
if __name__=="__main__":unittest.main()
