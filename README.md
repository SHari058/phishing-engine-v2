cat << 'EOF' > README.md
# Hybrid Phishing Detection Engine v2

A real-time phishing URL detection backend built with **FastAPI**, **scikit-learn / XGBoost**, **heuristic rules**, and **threat-intelligence APIs**, paired with a **Manifest V3 Chrome/Brave extension** that scans URLs before navigation.

## Architecture
- **FastAPI Backend (`app/main.py`)** — Exposes `POST /api/v1/scan`, `GET /api/v1/engine/status`, and Swagger docs at `/docs`.
- **ML Classifier (`scripts/train_models.py`)** — Trains and compares Random Forest vs. XGBoost on a real-world phishing dataset (`datasets/phishing_urls.csv`), saving the best artifact to `models/phishing_best_v1.joblib`.
- **Threat Intelligence** — Integrates live lookups for **VirusTotal**, **URLhaus**, and **Google Safe Browsing**.
- **Browser Extension (`extension_example/`)** — Intercepts top-level HTTP/HTTPS navigations via `chrome.webNavigation.onBeforeNavigate` and sends them to the local engine API.

## Current Model Metrics (`random_forest_real_v1`)
Trained on 100,000 unique URLs (`phishing=51,700`, `benign=48,300`):
- **Precision:** `0.8586`
- **Recall:** `0.7496`
- **F1 Score:** `0.8004`
- **False Positive Rate:** `0.1321`

## Setup & Usage

1. **Create a virtual environment and install dependencies**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
