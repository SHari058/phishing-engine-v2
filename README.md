# Hybrid Phishing Guard

A full-stack URL threat detection engine combining a **FastAPI** backend (`random_forest_real_v1` ML model + heuristic checks) with a **React / Vite / Tailwind** dashboard.

## Live Links
- **Website (Google Sites):** https://sites.google.com/view/hybrid-phishing-guard/full-page-embed
- **Frontend Dashboard (Vercel):** https://phishing-guard-ui.vercel.app
- **Backend API (Render):** https://phishing-engine-v2.onrender.com
- **API Docs (Swagger UI):** https://phishing-engine-v2.onrender.com/docs

## Features
- **Real-Time URL Scanner:** Breaks down URL anatomy (protocol, subdomain, root domain, TLD, path) and returns a verdict (`Safe`, `Suspicious`, or `Malicious`), risk score (`0–100`), and confidence percentage.
- **Hybrid Detection Engine:** Combines machine learning (`random_forest_real_v1`) with heuristic signals (`brand_in_subdomain`, `excessive_subdomains`, `suspicious_keywords`, `suspicious_tld`).
- **Bulk Scanning & History:** Scan multiple URLs at once, persist results in the backend database, and sync across devices.
- **Incident Reports:** Export printable PDF incident reports directly from any scan result.
- **Offline Fallback:** Automatically switches to local simulation if the backend is waking up from Render's free-tier sleep.

## Tech Stack
- **Frontend:** React, Vite, Tailwind CSS, Lucide React (deployed on Vercel)
- **Backend:** Python, FastAPI, Scikit-learn (`random_forest_real_v1`) (deployed on Render)

## Local Setup

### Frontend (`phishing-guard-ui`)
```bash
cd phishing-guard-ui
npm install
npm run dev
