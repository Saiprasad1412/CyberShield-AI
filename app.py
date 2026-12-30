from flask import Flask, render_template, request, redirect, url_for, session
from catboost import CatBoostClassifier
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import io
import base64

from database import users  # MongoDB collection
from flask_bcrypt import Bcrypt

# -----------------------------
# Flask App
# -----------------------------
app = Flask(__name__)
import os
from dotenv import load_dotenv
load_dotenv()
app.secret_key = os.environ["FLASK_SECRET_KEY"]

bcrypt = Bcrypt(app)

# -----------------------------
# Load CatBoost Model
# -----------------------------
model = CatBoostClassifier()
model.load_model("catboost_anomaly_model.cbm")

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
@app.route("/predict", methods=["GET", "POST"])
def predict():

    if "user" not in session:
        return redirect(url_for("login"))

    prediction = None

    if request.method == "POST":

        try:

            input_data = []

            for feature in top_features:

                value = request.form.get(feature)

                if value == "" or value is None:
                    value = 0

                input_data.append(float(value))

            df = pd.DataFrame([input_data], columns=top_features)

            pred = model.predict(df)[0]

            prediction = "Attack Detected" if pred == 1 else "Normal Traffic"

        except Exception as e:

            app.logger.exception("Prediction failed")
            prediction = "Prediction unavailable. Check the feature values."

    return render_template(
        "predict.html",
        features=top_features,
        prediction=prediction
    )


# -----------------------------
# Charts
# -----------------------------
@app.route("/charts")
def charts():

    importance = [10, 9, 8, 7, 6, 6, 5, 5, 4, 4, 3, 3, 2, 2, 1]

    plt.figure(figsize=(8, 5))

    sns.barplot(x=importance, y=top_features, palette="viridis")

    plt.title("Feature Importance")

    img = io.BytesIO()

    plt.savefig(img, format="png")

    img.seek(0)

    plot_url = base64.b64encode(img.getvalue()).decode()

    plt.close()

    return render_template("charts.html", plot_url=plot_url)

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    return render_template("dashboard.html")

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
