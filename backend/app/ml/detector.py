from pathlib import Path
from typing import Any, Dict, List
import joblib
import numpy as np
import pandas as pd
from shap import TreeExplainer


class ThreatDetector:
    def __init__(self, model_path: str = "backend/app/ml/artifacts/flowsentry_model_v1.joblib") -> None:
        resolved = Path(model_path)
        if not resolved.is_absolute() and not resolved.exists():
            alt = Path(__file__).resolve().parents[3] / model_path
            if alt.exists():
                resolved = alt
        if not resolved.exists():
            raise FileNotFoundError(f"Model artifact not found at {resolved}. Run ml_pipeline/train.py first.")

        bundle = joblib.load(resolved)
        self.feature_columns: List[str] = bundle["feature_columns"]
        self.scaler = bundle["scaler"]
        self.iso_forest = bundle["iso_forest"]
        self.xgb_clf = bundle["xgb_clf"]
        self.label_encoder = bundle["label_encoder"]
        background = bundle.get("background_sample")
        self.explainer = (
            TreeExplainer(self.xgb_clf, data=background)
            if background is not None
            else TreeExplainer(self.xgb_clf)
        )

    def _compute_severity(self, is_anomaly: bool, attack_category: str, confidence: float) -> str:
        if attack_category == "DoS" and confidence >= 0.75:
            return "CRITICAL"
        if attack_category in {"BruteForce", "PortScan"} and confidence >= 0.65:
            return "HIGH"
        if is_anomaly or attack_category != "Normal":
            return "MEDIUM"
        return "LOW"

    def _top_explanations(self, scaled_row: np.ndarray, class_idx: int, top_k: int = 5) -> List[Dict[str, Any]]:
        shap_vals = self.explainer.shap_values(scaled_row)
        if isinstance(shap_vals, list):
            row_vals = np.asarray(shap_vals[class_idx][0], dtype=float)
        else:
            arr = np.asarray(shap_vals, dtype=float)
            if arr.ndim == 3:
                row_vals = arr[0, :, class_idx]
            elif arr.ndim == 2:
                row_vals = arr[0]
            else:
                row_vals = np.zeros(len(self.feature_columns), dtype=float)

        ranked_indices = np.argsort(np.abs(row_vals))[::-1][:top_k]
        explanations: List[Dict[str, Any]] = []
        for idx in ranked_indices:
            feat_name = self.feature_columns[int(idx)]
            impact = float(row_vals[int(idx)])
            explanations.append({
                "feature": feat_name,
                "shap_value": round(impact, 4),
                "direction": "increases_risk" if impact >= 0 else "decreases_risk",
            })
        return explanations

    def analyze_flow(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        row_df = pd.DataFrame([{col: float(flow.get(col, 0.0)) for col in self.feature_columns}])
        scaled_row = self.scaler.transform(row_df)

        iso_raw = float(self.iso_forest.decision_function(scaled_row)[0])
        anomaly_score = round(float(max(0.0, min(1.0, 0.5 - iso_raw))), 4)
        is_anomaly = bool(self.iso_forest.predict(scaled_row)[0] == -1)

        probs = self.xgb_clf.predict_proba(scaled_row)[0]
        pred_idx = int(np.argmax(probs))
        confidence = round(float(probs[pred_idx]), 4)
        attack_category = str(self.label_encoder.inverse_transform([pred_idx])[0])

        is_attack = attack_category != "Normal"
        trigger_alert = bool(is_attack or (is_anomaly and anomaly_score >= 0.65))
        severity = self._compute_severity(is_anomaly, attack_category, confidence)
        explanations = self._top_explanations(scaled_row, pred_idx) if trigger_alert else []

        return {
            "alert": trigger_alert,
            "severity": severity,
            "attack_category": attack_category,
            "confidence": confidence,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "explanations": explanations,
        }
