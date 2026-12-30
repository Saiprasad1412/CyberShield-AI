from flask import Flask, render_template, request, redirect, url_for, session, abort, send_file, Response
import io
from pathlib import Path
import json
import secrets
import hashlib
import sqlite3
import re
import time
import threading
from collections import defaultdict, deque
from cybershield.history import HistoryStore, MongoHistoryStore, csv_report, pdf_report
from cybershield.accounts import AccountStore, MongoAccountStore, LegacyAccountStore
from cybershield.browser_history import BrowserHistory, MongoBrowserHistory, record as browser_record
from pymongo.errors import PyMongoError
from cybershield.research_model import assess_result, get_model
from cybershield.capture_agent import CaptureManager, available_interfaces, DURATIONS
capture_manager = CaptureManager()
from cybershield.flows import analyze_pcap, sample_capture, CaptureError, MAX_CAPTURE_BYTES


from flask_bcrypt import Bcrypt

# -----------------------------
# Flask App
# -----------------------------
app = Flask(__name__)
import os
from dotenv import load_dotenv
load_dotenv()
app.secret_key = os.environ["FLASK_SECRET_KEY"]
DEMO_MODE = os.environ.get("CYBERSHIELD_DEMO", "0") == "1"
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("RENDER") == "true", MAX_CONTENT_LENGTH=MAX_CAPTURE_BYTES + 32768)
app.jinja_env.globals["demo_mode"] = DEMO_MODE
if not DEMO_MODE and os.environ.get("MONGO_URI"):
    from database import users
else:
    users = None

bcrypt = Bcrypt(app)

def account_store():
    uri=os.environ.get("CYBERSHIELD_MONGO_URI")
    local=os.environ.get("CYBERSHIELD_ACCOUNT_DB")
    if uri:return MongoAccountStore(uri)
    if local and os.environ.get("RENDER")!="true":return AccountStore(local)
    if users is not None:return LegacyAccountStore(users)
    return None

def signed_in():
    return bool(session.get("account_id")) and session.get("user")!="Demo visitor"

@app.context_processor
def workspace_context():
    return {"account_available":bool(os.environ.get("CYBERSHIELD_MONGO_URI") or (os.environ.get("CYBERSHIELD_ACCOUNT_DB") and os.environ.get("RENDER")!="true") or users is not None),"signed_in":signed_in()}


# -----------------------------
# Home
# -----------------------------
@app.route("/")
def home():
    return render_template("home.html")


# -----------------------------
# Register
# -----------------------------
auth_attempts = defaultdict(deque)
auth_lock = threading.Lock()

def form_token():
    if "scan_token" not in session:
        session["scan_token"] = secrets.token_urlsafe(32)
    return session["scan_token"]

def form_csrf_ok():
    return secrets.compare_digest(request.form.get("csrf_token", "").encode("utf-8"), form_token().encode("utf-8"))

def auth_rate_ok():
    now=time.monotonic()
    key=request.remote_addr or "unknown"
    with auth_lock:
        for addr in list(auth_attempts):
            attempts=auth_attempts[addr]
            while attempts and attempts[0] < now-60:
                attempts.popleft()
            if not attempts:
                del auth_attempts[addr]
        if len(auth_attempts)>=10000 and key not in auth_attempts:
            return False
        bucket=auth_attempts[key]
        if len(bucket)>=10:
            return False
        bucket.append(now)
        return True

def auth_page(mode, error=None, status=200):
    return render_template("auth.html", mode=mode, token=form_token(), error=error), status

@app.route("/register", methods=["GET","POST"])
def register():
    store=account_store()
    if store is None:
        return auth_page("register","Account storage is not configured for this preview.",503) if request.method=="GET" else ("Account storage unavailable",403)
    if signed_in():return redirect(url_for("scan"))
    if request.method=="GET":
        return auth_page("register")
    if not form_csrf_ok():
        abort(403)
    if not auth_rate_ok():
        return auth_page("register","Too many attempts. Try again in a minute.",429)
    username=request.form.get("username","").strip()
    password=request.form.get("password","")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}",username) or not 8<=len(password.encode("utf-8"))<=72:
        return auth_page("register","Choose a 3–64 character username and an 8–72 byte password.",400)
    if request.form.get("confirm_password") != password:
        return auth_page("register","Passwords do not match.",400)
    try:
        if not store.create(username,bcrypt.generate_password_hash(password).decode("utf-8")):
            return auth_page("register","Unable to create account with those details.",409)
    except Exception:
        return auth_page("register","Account creation is unavailable. Please retry later.",503)
    return redirect(url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    store=account_store()
    if store is None:
        return auth_page("login","Account storage is not configured for this preview.",503) if request.method=="GET" else ("Account storage unavailable",403)
    if signed_in():return redirect(url_for("scan"))
    if request.method=="GET":
        return auth_page("login")
    if not form_csrf_ok():
        abort(403)
    if not auth_rate_ok():
        return auth_page("login","Too many attempts. Try again in a minute.",429)
    username=request.form.get("username","").strip()
    password=request.form.get("password","")
    if not username or len(username)>128 or not password or len(password.encode("utf-8"))>72:
        return auth_page("login","Invalid username or password.",401)
    try:
        user=store.get(username)
        if not user or not bcrypt.check_password_hash(user["password"],password):
            return auth_page("login","Invalid username or password.",401)
    except Exception:
        return auth_page("login","Sign-in unavailable. Please retry later.",503)
    if session.get("scan_token"):
        capture_manager.stop(session["scan_token"])
    session.clear()
    session["user"]=user["username"]
    session["account_id"]=user["id"]
    return redirect(url_for("dashboard"))

@app.get("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="favicon.svg"))

@app.get("/healthz")
def health():
    return {"status": "ok", "mode": "demo" if DEMO_MODE else "local"}

@app.get("/diagnostic-probe")
def diagnostic_probe():
    return {"probe": "cybershield-browser-v1"}, 200, {"Cache-Control": "no-store, max-age=0"}

@app.get("/demo")
def demo():
    if not DEMO_MODE:
        return redirect(url_for("login"))
    destination = {"history": "scan_history"}.get(request.args.get("view"), "dashboard")
    if session.get("user") == "Demo visitor" or signed_in():
        return redirect(url_for(destination))
    if session.get("scan_token"):
        capture_manager.stop(session["scan_token"])
    session.clear()
    session["user"] = "Demo visitor"
    return redirect(url_for(destination))

@app.route("/predict", methods=["GET", "POST"])
def predict():
    # The old manually encoded prediction form is retired.
    return redirect(url_for("scan") if session.get("user") else url_for("demo" if DEMO_MODE else "login"), code=303)

@app.route("/charts")
def charts():
    # Preserve bookmarks without exposing the retired classifier.
    return redirect(url_for("model_lab"))

@app.before_request
def limit_non_capture_requests():
    if request.endpoint != "scan" and request.content_length and request.content_length > 16384:
        abort(413)


@app.errorhandler(413)
def request_too_large(_error):
    if request.endpoint == "scan" and "user" in session:
        return render_template("scan.html", token=session.get("scan_token", ""), result=None,
                               error="Capture exceeds the 10 MiB file limit.", source=None), 413
    return "Request is too large.", 413


def local_capture_enabled():
    # Host validation prevents DNS rebinding; don't trust forwarded client addresses.
    host = request.host.split(":")[0].lower()
    return (os.environ.get("CYBERSHIELD_LOCAL_CAPTURE") == "1"
            and os.environ.get("RENDER") != "true"
            and request.remote_addr in ("127.0.0.1", "::1")
            and host in ("127.0.0.1", "localhost"))


@app.after_request
def protect_scan_response(response):
    if request.endpoint in ("scan", "capture_start", "capture_stop", "capture_status", "scan_history", "scan_report", "delete_summary", "save_browser_check", "browser_report", "delete_browser_check", "login", "register", "logout"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
    return response


def require_capture_owner():
    if not local_capture_enabled() or "user" not in session or "scan_token" not in session:
        abort(403)
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin and origin != request.host_url.rstrip("/"):
            abort(403)
        provided = request.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(provided.encode("utf-8"), session["scan_token"].encode("utf-8")):
            abort(403)
    return session["scan_token"]


@app.post("/capture/start")
def capture_start():
    owner = require_capture_owner()
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("interface"), str) or type(body.get("duration")) is not int:
        return {"error": "Choose an adapter and duration."}, 400
    try:
        capture_manager.start(owner, body["interface"], body["duration"], body.get("consent") is True)
    except ValueError as exc:
        return {"error": str(exc)}, 400
    return capture_manager.snapshot(owner)


@app.post("/capture/stop")
def capture_stop():
    owner = require_capture_owner()
    capture_manager.stop(owner)
    return capture_manager.snapshot(owner)


@app.get("/capture/status")
def capture_status():
    state = capture_manager.snapshot(require_capture_owner())
    if state.get("phase") == "complete" and state.get("result"):
        state["result"] = assess_result(state["result"])
    return state


def history_store():
    uri=os.environ.get("CYBERSHIELD_MONGO_URI")
    if uri:return MongoHistoryStore(uri)
    db_path=os.environ.get("CYBERSHIELD_HISTORY_DB")
    return HistoryStore(db_path) if db_path else None

def browser_history_store():
    uri=os.environ.get("CYBERSHIELD_MONGO_URI")
    if uri:return MongoBrowserHistory(uri)
    db_path=os.environ.get("CYBERSHIELD_HISTORY_DB")
    return BrowserHistory(db_path) if db_path else None

def history_owner():
    if not signed_in():abort(403)
    return hashlib.sha256(("account:"+str(session["account_id"])).encode()).hexdigest()

@app.post("/history/browser/save")
def save_browser_check():
    if not signed_in():abort(403)
    supplied=request.headers.get("X-CSRF-Token","")
    if not session.get("scan_token") or not secrets.compare_digest(supplied.encode(),session["scan_token"].encode()):abort(403)
    body=request.get_json(silent=True)
    if not isinstance(body,dict):return {"error":"Invalid request."},400
    try:
        owner=history_owner()
        row=browser_record(owner,body.get("request_id"),body.get("samples"),body.get("transport"))
        store=browser_history_store()
        if not store:return {"error":"History storage unavailable."},503
        store.save(owner,row)
        return {"saved":True,"id":row["id"]}
    except ValueError as exc:return {"error":str(exc)},400
    except (OSError,sqlite3.Error,PyMongoError):return {"error":"History storage unavailable. Retry later."},503

@app.get("/history/browser/<scan_id>/json")
def browser_report(scan_id):
    if not signed_in():abort(403)
    store=browser_history_store()
    row=store.get(history_owner(),scan_id) if store else None
    if row is None:abort(404)
    return Response(json.dumps(row,indent=2),mimetype="application/json",headers={"Content-Disposition":"attachment; filename=cybershield-browser-summary.json","Cache-Control":"no-store"})

@app.post("/history/browser/<scan_id>/delete")
def delete_browser_check(scan_id):
    if not signed_in() or not form_csrf_ok():abort(403)
    store=browser_history_store()
    if not store or not store.delete(history_owner(),scan_id):abort(404)
    return redirect(url_for("scan_history"))

@app.get("/privacy")
def privacy():
    return render_template("privacy.html")

@app.get("/model-lab")
def model_lab():
    reports=[]
    for name in ("benchmark-round1.json", "benchmark-round2.json"):
        path=Path(__file__).with_name("models") / name
        if path.is_file():
            reports.append(json.loads(path.read_text(encoding="utf-8")))
    return render_template("model_lab.html", reports=reports)


@app.get("/history")
def scan_history():
    token=form_token()
    if not signed_in():return render_template("history.html",records=[],browser_records=[],enabled=False,guest=True,token=token)
    try:
        store=history_store();browser_store=browser_history_store();owner=history_owner()
        records=store.list(owner) if store else [];browser_records=browser_store.list(owner) if browser_store else []
        return render_template("history.html",records=records,browser_records=browser_records,enabled=store is not None,guest=False,token=token)
    except (OSError,sqlite3.Error,PyMongoError):return render_template("history.html",records=[],browser_records=[],enabled=False,guest=False,token=token),503


@app.get("/history/<scan_id>/<kind>")
def scan_report(scan_id, kind):
    if not signed_in():
        abort(403)
    store = history_store()
    row = store.get(history_owner(), scan_id) if store else None
    if row is None:
        abort(404)
    if kind == "pdf":
        return send_file(pdf_report(row), as_attachment=True, download_name="cybershield-scan.pdf", mimetype="application/pdf", max_age=0)
    if kind == "csv":
        return Response(csv_report(row), mimetype="text/csv", headers={"Content-Disposition":"attachment; filename=cybershield-scan.csv","Cache-Control":"no-store"})
    abort(404)


@app.post("/history/<scan_id>/delete")
def delete_summary(scan_id):
    if not signed_in() or not session.get("scan_token"):
        abort(403)
    token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(token.encode("utf-8"), session["scan_token"].encode("utf-8")):
        abort(403)
    store = history_store()
    if not store or not store.delete(history_owner(), scan_id):
        abort(404)
    return redirect(url_for("scan_history"))


@app.route("/scan", methods=["GET", "POST"])
def scan():
    if "user" not in session:
        return redirect(url_for("login"))
    if "scan_token" not in session:
        session["scan_token"] = secrets.token_urlsafe(32)
    result, error, source, saved = None, None, None, False
    status = 200
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        if not secrets.compare_digest(supplied.encode("utf-8"), session["scan_token"].encode("utf-8")):
            abort(400)
        try:
            method = request.form.get("method")
            if method == "sample":
                result = assess_result(analyze_pcap(sample_capture()))
                source = "Synthetic offline sample"
            elif method == "pcap":
                if request.form.get("consent") != "yes":
                    raise CaptureError("Confirm that you are authorized to analyze and upload this capture.")
                upload = request.files.get("capture")
                if not upload or not upload.filename:
                    raise CaptureError("Choose a classic PCAP file.")
                data = upload.stream.read(MAX_CAPTURE_BYTES + 1)
                result = assess_result(analyze_pcap(data))
                source = "User-provided PCAP"
            else:
                raise CaptureError("Select a supported scan method.")
            if result and request.form.get("save_summary") == "yes" and signed_in():
                store = history_store()
                if store:
                    try:
                        store.save(history_owner(), source, result)
                        saved = True
                    except (OSError, sqlite3.Error, PyMongoError):
                        error = "Analysis completed, but its summary could not be saved."
        except CaptureError as exc:
            error, status = str(exc), 400
    return render_template("scan.html", token=session["scan_token"], result=result,
                           error=error, source=source,
                           history_enabled=signed_in() and bool(os.environ.get("CYBERSHIELD_HISTORY_DB") or os.environ.get("CYBERSHIELD_MONGO_URI")), saved=saved), status


@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    return redirect(url_for("scan"))

# -----------------------------
# Logout
# -----------------------------
@app.route("/logout", methods=["GET","POST"])
def logout():
    if request.method == "GET":
        return render_template("logout.html", token=form_token())
    if not form_csrf_ok():
        abort(403)
    if session.get("scan_token"):
        capture_manager.stop(session["scan_token"])
    session.clear()
    return redirect(url_for("home"))

# -----------------------------
# Run App
# -----------------------------
if __name__ == "__main__":
    app.run(debug=False)
