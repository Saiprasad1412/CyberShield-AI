"""Bounded browser connection observations; no IP, packet or browser estimates retained."""
from datetime import datetime, timezone
from statistics import median
import hashlib
import json
import math
import re
import sqlite3
from pathlib import Path
from contextlib import contextmanager
from cybershield.accounts import mongo_database

def summary(samples,transport):
    if type(samples) is not list or len(samples)!=4 or transport not in ("HTTPS","HTTP","Local HTTP"):
        raise ValueError("Complete all four requests first.")
    if any(type(s) is not dict or type(s.get("ok")) is not bool or type(s.get("ms")) is not int or not 0<=s["ms"]<=120000 for s in samples):
        raise ValueError("Invalid measurement.")
    times=[s["ms"] for s in samples if s["ok"]]
    typical=median(times) if times else None
    spread=max(times)-min(times) if times else None
    suspicious=len(times)<4 or (typical is not None and typical>1500) or (spread is not None and spread>250 and max(times)>3*max(typical,1)) or transport=="HTTP"
    return {"label":"Suspicious connection signal" if suspicious else "Normal connection", "reached":len(times),"median":typical,"spread":spread,"transport":transport,"scope":"User-submitted browser connection observations, not verified device intrusion data."}

def record(owner,request_id,samples,transport):
    if not isinstance(request_id,str) or not re.fullmatch(r"[a-f0-9]{32}",request_id):raise ValueError("Invalid scan reference.")
    return dict(id=hashlib.sha256((owner+":"+request_id).encode()).hexdigest(),created=datetime.now(timezone.utc).isoformat(),**summary(samples,transport))

class BrowserHistory:
    def __init__(self,path):self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
    @contextmanager
    def connect(self):
        conn=sqlite3.connect(self.path,timeout=5);conn.row_factory=sqlite3.Row
        conn.execute("CREATE TABLE IF NOT EXISTS browser_checks (id TEXT PRIMARY KEY, owner TEXT NOT NULL, created TEXT NOT NULL, payload TEXT NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS browser_owner_created ON browser_checks(owner,created)")
        try:
            with conn:yield conn
        finally:conn.close()
    def save(self,owner,row):
        with self.connect() as conn:
            conn.execute("INSERT OR IGNORE INTO browser_checks VALUES(?,?,?,?)",(row["id"],owner,row["created"],json.dumps(row)))
            conn.execute("DELETE FROM browser_checks WHERE owner=? AND id NOT IN (SELECT id FROM browser_checks WHERE owner=? ORDER BY created DESC LIMIT 100)",(owner,owner))
    def list(self,owner):
        with self.connect() as conn:return [json.loads(r["payload"]) for r in conn.execute("SELECT payload FROM browser_checks WHERE owner=? ORDER BY created DESC",(owner,))]
    def get(self,owner,id):
        with self.connect() as conn:
            row=conn.execute("SELECT payload FROM browser_checks WHERE owner=? AND id=?",(owner,id)).fetchone()
            return json.loads(row["payload"]) if row else None
    def delete(self,owner,id):
        with self.connect() as conn:return conn.execute("DELETE FROM browser_checks WHERE owner=? AND id=?",(owner,id)).rowcount==1

class MongoBrowserHistory:
    def __init__(self,uri):self.rows=mongo_database(uri)["browser_checks"]
    def save(self,owner,row):
        data={**row,"owner":owner}
        self.rows.update_one({"_id":row["id"],"owner":owner},{"$setOnInsert":data},upsert=True)
        excess=[r["_id"] for r in self.rows.find({"owner":owner},{"_id":1}).sort("created",-1).skip(100)]
        if excess:self.rows.delete_many({"owner":owner,"_id":{"$in":excess}})
    def list(self,owner):return list(self.rows.find({"owner":owner},{"_id":0,"owner":0}).sort("created",-1).limit(100))
    def get(self,owner,id):return self.rows.find_one({"owner":owner,"_id":id},{"_id":0,"owner":0})
    def delete(self,owner,id):return self.rows.delete_one({"owner":owner,"_id":id}).deleted_count==1
