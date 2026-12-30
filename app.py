from flask import Flask, render_template, request, redirect, url_for, session, abort
from catboost import CatBoostClassifier
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
import io
import base64
import math
from functools import lru_cache
from pathlib import Path
import json
import secrets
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
if not DEMO_MODE:
    from database import users
else:
    users = None

bcrypt = Bcrypt(app)

# -----------------------------
# Load CatBoost Model
# -----------------------------
model = CatBoostClassifier()
model.load_model(str(Path(__file__).with_name("catboost_anomaly_model.cbm")))
SAMPLES = json.loads(Path(__file__).with_name("demo_samples.json").read_text())

# -----------------------------
# Top Features
# -----------------------------
top_features = [
    "count",
    "src_bytes",
    "dst_bytes",
    "dst_host_same_src_port_rate",
    "service",
    "protocol_type",
    "dst_host_serror_rate",
    "hot",
    "dst_host_srv_serror_rate",
    "dst_host_same_srv_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_srv_diff_host_rate",
    "wrong_fragment",
    "dst_host_rerror_rate"
]

# -----------------------------
# Home
# -----------------------------
@app.route("/")
def home():
    return render_template("home.html")


# @app.route("/logout")
# def logout():
#     # Remove logged-in user from session
#     session.pop("user", None)

#     # Redirect to home page
#     return redirect(url_for("home"))

# -----------------------------
# Register
# -----------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if DEMO_MODE:
        return redirect(url_for("demo")) if request.method == "GET" else ("Registration disabled in public demo", 403)
    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        # Check if user already exists
        existing_user = users.find_one({"username": username})

        if existing_user:
            return "❌ Username already exists."

        # Hash password
        hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

        # Save to MongoDB
        users.insert_one({
            "username": username,
            "password": hashed_password
        })

        return redirect(url_for("login"))

    return render_template("register.html")


# -----------------------------
# Login
# -----------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if DEMO_MODE:
        return redirect(url_for("demo")) if request.method == "GET" else ("Account login disabled in public demo", 403)

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        user = users.find_one({"username": username})

        if user and bcrypt.check_password_hash(user["password"], password):

            session["user"] = username

            return redirect(url_for("dashboard"))

        else:
            return "❌ Invalid Username or Password"

    return render_template("login.html")


# -----------------------------
# Predict
# -----------------------------
@app.get("/healthz")
def health():
    return {"status": "ok", "mode": "demo" if DEMO_MODE else "local"}

@app.get("/demo")
def demo():
    if not DEMO_MODE:
        return redirect(url_for("login"))
    session.clear()
    session["user"] = "Demo visitor"
    return redirect(url_for("dashboard"))

@app.route("/predict", methods=["GET", "POST"])
def predict():
    if "user" not in session:
        return redirect(url_for("login"))
    prediction = None
    error = None
    sample = SAMPLES.get(request.args.get("sample", ""), {})
    if request.method == "POST":
        try:
            input_data = []
            for feature in top_features:
                value = request.form.get(feature)
                if value is None or value == "":
                    raise ValueError("Missing input")
                val = float(value)
                if not math.isfinite(val) or val < 0 or val > 1e12 or ("rate" in feature and val > 1):
                    raise ValueError("Invalid value")
                if "rate" not in feature and not val.is_integer():
                    raise ValueError("Expected integer")
                input_data.append(val)
            df = pd.DataFrame([input_data], columns=top_features)
            pred = model.predict(df, thread_count=1)[0]
            prediction = "Attack Detected" if pred == 1 else "Normal Traffic"
        except (ValueError, TypeError):
            error = "Enter valid non-negative numeric feature values. Rates must be between 0 and 1."
        except Exception:
            app.logger.exception("Prediction failed")
            error = "Prediction unavailable. Check the feature values."
    return render_template("predict.html", features=top_features, prediction=prediction, error=error, sample=sample)

# -----------------------------
# Charts
# -----------------------------
@lru_cache(maxsize=1)
def feature_chart():
    importance = model.get_feature_importance()

    plt.figure(figsize=(8, 5))

    sns.barplot(x=importance, y=top_features, hue=top_features, palette="viridis", legend=False)

    plt.title("Saved CatBoost Model Feature Importance")
    plt.tight_layout()

    img = io.BytesIO()

    plt.savefig(img, format="png")

    img.seek(0)

    plot_url = base64.b64encode(img.getvalue()).decode()

    plt.close()

    return plot_url

@app.route("/charts")
def charts():
    return render_template("charts.html", plot_url=feature_chart())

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


@app.route("/scan", methods=["GET", "POST"])
def scan():
    if "user" not in session:
        return redirect(url_for("login"))
    if "scan_token" not in session:
        session["scan_token"] = secrets.token_urlsafe(32)
    result, error, source = None, None, None
    status = 200
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        if not secrets.compare_digest(supplied.encode("utf-8"), session["scan_token"].encode("utf-8")):
            abort(400)
        try:
            method = request.form.get("method")
            if method == "sample":
                result = analyze_pcap(sample_capture())
                source = "Synthetic offline sample"
            elif method == "pcap":
                if request.form.get("consent") != "yes":
                    raise CaptureError("Confirm that you are authorized to analyze and upload this capture.")
                upload = request.files.get("capture")
                if not upload or not upload.filename:
                    raise CaptureError("Choose a classic PCAP file.")
                data = upload.stream.read(MAX_CAPTURE_BYTES + 1)
                result = analyze_pcap(data)
                source = "User-provided PCAP"
            else:
                raise CaptureError("Select a supported scan method.")
        except CaptureError as exc:
            error, status = str(exc), 400
    return render_template("scan.html", token=session["scan_token"], result=result,
                           error=error, source=source), status


@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    return redirect(url_for("scan"))

# -----------------------------
# Logout
# -----------------------------
@app.route("/logout")
def logout():

    session.pop("user", None)

    return redirect(url_for("home"))


# -----------------------------
# Run App
# -----------------------------
if __name__ == "__main__":
    app.run(debug=False)
