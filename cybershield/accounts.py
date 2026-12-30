"""Account storage and optional durable MongoDB backend. Local SQLite is isolated."""
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
import sqlite3
import uuid
import os
import re
from urllib.parse import quote_plus
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

class AccountStore:
    def __init__(self,path):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
    @contextmanager
    def connect(self):
        conn=sqlite3.connect(self.path,timeout=5);conn.row_factory=sqlite3.Row
        conn.execute("CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password TEXT NOT NULL)")
        try:
            with conn:yield conn
        finally:conn.close()
    def create(self,username,password):
        try:
            with self.connect() as conn:conn.execute("INSERT INTO accounts VALUES (?,?,?)",(uuid.uuid4().hex,username,password))
            return True
        except sqlite3.IntegrityError:return False
    def get(self,username):
        with self.connect() as conn:
            row=conn.execute("SELECT id, username, password FROM accounts WHERE username=? COLLATE NOCASE",(username,)).fetchone()
            return dict(row) if row else None

def mongo_uri():
    """Allow either a single URI or split Render secrets. Never log credentials."""
    uri=os.environ.get("CYBERSHIELD_MONGO_URI","")
    if uri:return uri
    host=os.environ.get("CYBERSHIELD_MONGO_HOST","")
    user=os.environ.get("CYBERSHIELD_MONGO_USER","")
    password=os.environ.get("CYBERSHIELD_MONGO_PASSWORD","")
    if not host or not user or not password:return None
    if not re.fullmatch(r"[a-zA-Z0-9.-]+\.mongodb\.net",host):return None
    return "mongodb+srv://"+quote_plus(user)+":"+quote_plus(password)+"@"+host+"/?retryWrites=true&w=majority&authSource=admin"

@lru_cache(maxsize=2)
def mongo_database(uri):
    return MongoClient(uri,serverSelectionTimeoutMS=4000,connectTimeoutMS=4000,maxPoolSize=12,minPoolSize=0)["cybershield_v2"]

class MongoAccountStore:
    def __init__(self,uri):self.users=mongo_database(uri)["accounts"]
    def create(self,username,password):
        try:
            self.users.insert_one({"_id":username.casefold(),"id":uuid.uuid4().hex,"username":username,"password":password})
            return True
        except DuplicateKeyError:return False
    def get(self,username):
        return self.users.find_one({"_id":username.casefold()},{"_id":0})

class LegacyAccountStore:
    """Existing non-demo accounts remain readable without creating duplicates."""
    def __init__(self,users):self.users=users
    def get(self,username):
        user=self.users.find_one({"username":username})
        return {"id":str(user["_id"]),"username":user["username"],"password":user["password"]} if user else None
    def create(self,username,password):
        if self.get(username):return False
        try:self.users.insert_one({"_id":"account:"+username.casefold(),"username":username,"password":password});return True
        except DuplicateKeyError:return False
