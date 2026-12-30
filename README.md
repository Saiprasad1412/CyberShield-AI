# CyberShield AI — Intelligent Network Traffic Anomaly Detection

Academic team major project: machine-learning prototype for classifying network traffic as normal or attack-like from 15 selected KDD Cup 1999 features. The Flask interface includes sign-in, prediction, and a feature/chart view. A trained CatBoost classifier is included, as is the original training notebook with execution outputs cleared for publication.

## Stack
Python, Flask, CatBoost, pandas, NumPy, scikit-learn, MongoDB, Jinja templates, HTML/CSS.

## Local setup
1. Use Python 3.11 or 3.12 and create a virtual environment.
2. Install dependencies: `pip install -r requirements.txt`.
3. Copy `.env.example` to `.env`. Set a unique random Flask secret and an authorized MongoDB URI. Do not commit credentials.
4. From the repository root: `python app.py`. Open the local Flask URL.
5. Create a local test account in the application before opening predictions.

The model expects numeric preprocessed input in the same order and encoding as training (including label-encoded service and protocol type). This original checkpoint is not a live packet-capture or production intrusion-detection service.

## Training data and limitations
The notebook uses the public KDD Cup 1999 dataset. Obtain the dataset from its official source and prepare the CSV as described by the notebook; data files are excluded from this source repository. The dataset is historical and cannot establish modern network detection performance. Charts in the original UI are illustrative; current evaluation, leakage checks, model calibration and usability improvements are planned. No accuracy figure is claimed without reproducible verification.

The trained CatBoost model is provided in its native CBM format; serialized pickle files, recordings, private configuration and local environments are excluded.
