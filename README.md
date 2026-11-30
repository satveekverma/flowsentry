# FlowSentry — AI-Powered Network Anomaly Detection & Threat Investigation Platform

Hybrid unsupervised anomaly detection (`IsolationForest`) + supervised multi-class classification (`XGBoost`) with `SHAP` feature attributions for network flow threat detection, backed by FastAPI, SQLAlchemy, and a Next.js SOC dashboard.

## Architecture

- **`ml_pipeline/train.py`**: Trains scaler, Isolation Forest, XGBoost classifier, and SHAP explainer on UNSW-NB15 or synthetic flow data and exports `backend/app/ml/artifacts/flowsentry_model_v1.joblib`.
- **`backend/app/`**: FastAPI service exposing `/api/v1/health`, `/api/v1/flows/analyze`, `/api/v1/flows`, and `/api/v1/flows/stats`, persisting records via SQLAlchemy.
- **`frontend/`**: Next.js SOC console for submitting flow payloads, viewing alert statistics, and inspecting SHAP explanations.

## Local Development

```bash
cd ~/flowsentry
source venv/bin/activate
python3 -m pytest -v backend/tests/test_api.py
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload