# CyberShield AI v2 — local research preview

A modular, permission-based network flow analysis and research anomaly scoring tool.
The original KDD model is archived in Git; its manual prediction screens are retired.
The current detector is a Random Forest research benchmark, not a production IDS.

## Start the local preview (Windows)
Use the D-drive checkout and its Python 3.12 environment:
```powershell
cd D:\Network-Anomaly-Detection
.\Start-Preview.ps1
```
Open http://127.0.0.1:4290/. Browser connection diagnostics, the demo sample and authorized PCAP upload require no driver. Browser checks are limited to this app connection and cannot detect device-wide intrusions. The experimental local capture backend is not exposed in the user interface or enabled by the preview launcher. Guests can check their browser without signing in; accounts are needed to save optional private summaries. Local preview uses isolated SQLite accounts and history. Hosted persistent accounts and history require a dedicated configured CYBERSHIELD_MONGO_URI; do not enable ephemeral account storage on Render. See docs/ARCHITECTURE.md and docs/MODEL_EVALUATION.md.
Use requirements.txt for the application, requirements-local.txt for Scapy,
requirements-research.txt for the benchmark. No credentials, PCAPs or training
CSV are committed. Run tests with python -m unittest discover -s tests -v in the
D-drive environment.

## Legacy baseline (preserved below)
# CyberShield AI — Intelligent Network Traffic Anomaly Detection

Academic project: machine-learning prototype for classifying network traffic as normal or attack-like from 15 selected KDD Cup 1999 features. The Flask interface includes sign-in, prediction, and a feature/chart view. A trained CatBoost classifier is included, as is the original training notebook with execution outputs cleared for publication.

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
The notebook uses the public KDD Cup 1999 dataset. Obtain the dataset from its official source and prepare the CSV as described by the notebook; data files are excluded from this source repository. The dataset is historical and cannot establish modern network detection performance. Feature importance is read from the saved model; the historical confusion matrix is not a new evaluation. current evaluation, leakage checks, model calibration and usability improvements are planned. No accuracy figure is claimed without reproducible verification.

The trained CatBoost model is provided in its native CBM format; serialized pickle files, recordings, private configuration and local environments are excluded.

## Hosted demo
Set CYBERSHIELD_DEMO=1, FLASK_SECRET_KEY to a generated secret and run gunicorn --workers 1 --threads 1 --bind 0.0.0.0:$PORT app:app. Demo mode never connects to MongoDB, disables account submissions, and offers browser diagnostics, optional PCAP research analysis and historical classification. It provides two transformed public KDD examples to explore predictions. No live traffic is collected.
