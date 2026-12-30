"""Opt-in aggregate history only: no endpoint addresses or packet content persisted."""
import csv
from contextlib import contextmanager
from datetime import datetime, timezone
import io
from pathlib import Path
import sqlite3
import uuid

FIELDS = ("id", "created", "source", "packets", "supported", "skipped", "flows", "schema")

class HistoryStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, created TEXT NOT NULL, source TEXT NOT NULL,
            packets INTEGER NOT NULL, supported INTEGER NOT NULL, skipped INTEGER NOT NULL,
            flows INTEGER NOT NULL, schema TEXT NOT NULL)""")
        conn.execute("CREATE INDEX IF NOT EXISTS scans_owner_created ON scans(owner, created)")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def save(self, owner, source, result):
        scan_id = uuid.uuid4().hex
        with self.connect() as conn:
            conn.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (scan_id, owner, datetime.now(timezone.utc).isoformat(), source,
                          int(result["packets_observed"]), int(result["packets_supported"]),
                          int(result["packets_skipped"]), int(result["flow_count"]), result["schema"]))
            # Bounded retention; keep 100 most recent summaries for each owner only.
            conn.execute("""DELETE FROM scans WHERE owner=? AND id NOT IN (
                SELECT id FROM scans WHERE owner=? ORDER BY created DESC LIMIT 100)""",(owner,owner))
        return scan_id

    def list(self, owner):
        with self.connect() as conn:
            return [dict(row) for row in conn.execute("SELECT id, created, source, packets, supported, skipped, flows, schema FROM scans WHERE owner=? ORDER BY created DESC",(owner,))]

    def get(self, owner, scan_id):
        with self.connect() as conn:
            row=conn.execute("SELECT id, created, source, packets, supported, skipped, flows, schema FROM scans WHERE owner=? AND id=?",(owner,scan_id)).fetchone()
            return dict(row) if row else None

    def delete(self, owner, scan_id):
        with self.connect() as conn:
            return conn.execute("DELETE FROM scans WHERE owner=? AND id=?",(owner,scan_id)).rowcount == 1

def csv_report(row):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerow({k:row[k] for k in FIELDS})
    return output.getvalue()

def pdf_report(row):
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.colors import HexColor
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w,h = A4
    c.setFillColor(HexColor("#0c1827"));c.rect(0,h-150,w,150,fill=1,stroke=0)
    c.setFillColor(HexColor("#59e2c5"));c.setFont("Helvetica-Bold",12);c.drawString(42,h-46,"CYBERSHIELD AI / SCAN SUMMARY")
    c.setFillColor(HexColor("#ffffff"));c.setFont("Helvetica-Bold",29);c.drawString(42,h-88,"Network flow analysis")
    c.setFont("Helvetica",11);c.drawString(42,h-113,row["source"])
    c.setFillColor(HexColor("#112235"));c.setFont("Helvetica",11);c.drawString(42,h-181,"Recorded: "+row["created"][:19].replace("T"," ")+" UTC")
    for i,(label,key) in enumerate([("Packets observed","packets"),("Supported","supported"),("Flows","flows"),("Skipped","skipped")]):
        x=42+i*128;c.setFillColor(HexColor("#e9f4f1"));c.roundRect(x,h-276,119,68,8,fill=1,stroke=0)
        c.setFillColor(HexColor("#23465c"));c.setFont("Helvetica",9);c.drawString(x+10,h-230,label)
        c.setFillColor(HexColor("#0a6154"));c.setFont("Helvetica-Bold",22);c.drawString(x+10,h-255,str(row[key]))
    c.setFillColor(HexColor("#112235"));c.setFont("Helvetica-Bold",15);c.drawString(42,h-324,"Scope and limitations")
    c.setFont("Helvetica",11)
    for i,line in enumerate(["This report contains measured aggregate traffic metadata only.",
        "Raw packets and endpoint addresses are not stored in scan history.",
        "A scan is not proof that a device is safe or compromised.",
        "Schema: "+row["schema"],"Reference: "+row["id"]]):
        c.drawString(42,h-351-i*21,line)
    c.setFillColor(HexColor("#67808c"));c.setFont("Helvetica",9);c.drawString(42,44,"CyberShield AI | Research and educational monitoring | 1")
    c.showPage();c.save();buf.seek(0)
    return buf

class MongoHistoryStore:
    """Cloud equivalent of aggregate SQLite history, isolated by owner."""
    def __init__(self, uri):
        from cybershield.accounts import mongo_database
        self.rows=mongo_database(uri)["flow_summaries"]
    def save(self,owner,source,result):
        scan_id=uuid.uuid4().hex
        self.rows.insert_one({"_id":scan_id,"id":scan_id,"owner":owner,"created":datetime.now(timezone.utc).isoformat(),"source":source,"packets":int(result["packets_observed"]),"supported":int(result["packets_supported"]),"skipped":int(result["packets_skipped"]),"flows":int(result["flow_count"]),"schema":result["schema"]})
        excess=[r["_id"] for r in self.rows.find({"owner":owner},{"_id":1}).sort("created",-1).skip(100)]
        if excess:self.rows.delete_many({"owner":owner,"_id":{"$in":excess}})
        return scan_id
    def list(self,owner):return list(self.rows.find({"owner":owner},{"_id":0,"owner":0}).sort("created",-1).limit(100))
    def get(self,owner,scan_id):return self.rows.find_one({"owner":owner,"_id":scan_id},{"_id":0,"owner":0})
    def delete(self,owner,scan_id):return self.rows.delete_one({"owner":owner,"_id":scan_id}).deleted_count==1
