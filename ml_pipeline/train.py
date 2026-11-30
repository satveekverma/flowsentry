from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from shap import TreeExplainer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

FEATURE_COLUMNS = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "sloss", "dloss", "sinpkt", "dinpkt", "sjit",
    "djit", "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
]

ATTACK_CATEGORIES = ["Normal", "DoS", "PortScan", "BruteForce", "Reconnaissance"]


def generate_synthetic_flows(n_samples: int = 6000, random_state: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(random_state)
    rows_per_class = n_samples // len(ATTACK_CATEGORIES)
    frames = []

    for category in ATTACK_CATEGORIES:
        n = rows_per_class
        if category == "Normal":
            df_cat = pd.DataFrame({
                "dur": rng.uniform(0.05, 3.0, n),
                "spkts": rng.integers(4, 40, n),
                "dpkts": rng.integers(4, 45, n),
                "sbytes": rng.integers(300, 15000, n),
                "dbytes": rng.integers(300, 25000, n),
                "rate": rng.uniform(5.0, 250.0, n),
                "sttl": rng.choice([64, 128], n),
                "dttl": rng.choice([64, 128], n),
                "sload": rng.uniform(1000.0, 80000.0, n),
                "dload": rng.uniform(1000.0, 120000.0, n),
                "sloss": rng.integers(0, 2, n),
                "dloss": rng.integers(0, 2, n),
                "sinpkt": rng.uniform(1.0, 50.0, n),
                "dinpkt": rng.uniform(1.0, 50.0, n),
                "sjit": rng.uniform(0.1, 15.0, n),
                "djit": rng.uniform(0.1, 15.0, n),
                "ct_srv_src": rng.integers(1, 8, n),
                "ct_state_ttl": rng.integers(0,


cat << 'EOF' > ml_pipeline/train.py
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from shap import TreeExplainer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

FEATURE_COLUMNS = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "sloss", "dloss", "sinpkt", "dinpkt", "sjit",
    "djit", "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
]

ATTACK_CATEGORIES = ["Normal", "DoS", "PortScan", "BruteForce", "Reconnaissance"]


def generate_synthetic_flows(n_samples: int = 6000, random_state: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(random_state)
    rows_per_class = n_samples // len(ATTACK_CATEGORIES)
    frames = []

    for category in ATTACK_CATEGORIES:
        n = rows_per_class
        if category == "Normal":
            df_cat = pd.DataFrame({
                "dur": rng.uniform(0.05, 3.0, n),
                "spkts": rng.integers(4, 40, n),
                "dpkts": rng.integers(4, 45, n),
                "sbytes": rng.integers(300, 15000, n),
                "dbytes": rng.integers(300, 25000, n),
                "rate": rng.uniform(5.0, 250.0, n),
                "sttl": rng.choice([64, 128], n),
                "dttl": rng.choice([64, 128], n),
                "sload": rng.uniform(1000.0, 80000.0, n),
                "dload": rng.uniform(1000.0, 120000.0, n),
                "sloss": rng.integers(0, 2, n),
                "dloss": rng.integers(0, 2, n),
                "sinpkt": rng.uniform(1.0, 50.0, n),
                "dinpkt": rng.uniform(1.0, 50.0, n),
                "sjit": rng.uniform(0.1, 15.0, n),
                "djit": rng.uniform(0.1, 15.0, n),
                "ct_srv_src": rng.integers(1, 8, n),
                "ct_state_ttl": rng.integers(0, 3, n),
                "ct_dst_ltm": rng.integers(1, 8, n),
                "ct_src_dport_ltm": rng.integers(1, 6, n),
            })
        elif category == "DoS":
            df_cat = pd.DataFrame({
                "dur": rng.uniform(0.001, 0.25, n),
                "spkts": rng.integers(150, 1200, n),
                "dpkts": rng.integers(0, 10, n),
                "sbytes": rng.integers(9000, 150000, n),
                "dbytes": rng.integers(0, 1200, n),
                "rate": rng.uniform(2000.0, 50000.0, n),
                "sttl": rng.choice([64, 254], n),
                "dttl": rng.integers(0, 64, n),
                "sload": rng.uniform(500000.0, 8000000.0, n),
                "dload": rng.uniform(0.0, 20000.0, n),
                "sloss": rng.integers(5, 80, n),
                "dloss": rng.integers(0, 5, n),
                "sinpkt": rng.uniform(0.01, 1.0, n),
                "dinpkt": rng.uniform(10.0, 500.0, n),
                "sjit": rng.uniform(0.01, 2.0, n),
                "djit": rng.uniform(5.0, 100.0, n),
                "ct_srv_src": rng.integers(20, 100, n),
                "ct_state_ttl": rng.integers(3, 12, n),
                "ct_dst_ltm": rng.integers(20, 100, n),
                "ct_src_dport_ltm": rng.integers(1, 10, n),
            })
        elif category == "PortScan":
            df_cat = pd.DataFrame({
                "dur": rng.uniform(0.0005, 0.05, n),
                "spkts": rng.integers(1, 4, n),
                "dpkts": rng.integers(0, 2, n),
                "sbytes": rng.integers(40, 240, n),
                "dbytes": rng.integers(0, 120, n),
                "rate": rng.uniform(500.0, 15000.0, n),
                "sttl": rng.choice([64, 128, 254], n),
                "dttl": rng.choice([0, 64, 128], n),
                "sload": rng.uniform(10000.0, 500000.0, n),
                "dload": rng.uniform(0.0, 5000.0, n),
                "sloss": rng.integers(0, 1, n),
                "dloss": rng.integers(0, 1, n),
                "sinpkt": rng.uniform(0.01, 2.0, n),
                "dinpkt": rng.uniform(0.0, 200.0, n),
                "sjit": rng.uniform(0.0, 1.0, n),
                "djit": rng.uniform(0.0, 50.0, n),
                "ct_srv_src": rng.integers(15, 90, n),
                "ct_state_ttl": rng.integers(1, 8, n),
                "ct_dst_ltm": rng.integers(15, 90, n),
                "ct_src_dport_ltm": rng.integers(25, 150, n),
            })
        elif category == "BruteForce":
            df_cat = pd.DataFrame({
                "dur": rng.uniform(0.1, 2.0, n),
                "spkts": rng.integers(8, 35, n),
                "dpkts": rng.integers(6, 30, n),
                "sbytes": rng.integers(800, 6000, n),
                "dbytes": rng.integers(600, 5000, n),
                "rate": rng.uniform(80.0, 1200.0, n),
                "sttl": rng.choice([64, 128], n),
                "dttl": rng.choice([64, 128], n),
                "sload": rng.uniform(20000.0, 350000.0, n),
                "dload": rng.uniform(15000.0, 300000.0, n),
                "sloss": rng.integers(0, 4, n),
                "dloss": rng.integers(0, 4, n),
                "sinpkt": rng.uniform(0.5, 15.0, n),
                "dinpkt": rng.uniform(0.5, 15.0, n),
                "sjit": rng.uniform(0.2, 8.0, n),
                "djit": rng.uniform(0.2, 8.0, n),
                "ct_srv_src": rng.integers(15, 80, n),
                "ct_state_ttl": rng.integers(1, 6, n),
                "ct_dst_ltm": rng.integers(15, 80, n),
                "ct_src_dport_ltm": rng.integers(10, 60, n),
            })
        else:
            df_cat = pd.DataFrame({
                "dur": rng.uniform(0.02, 5.0, n),
                "spkts": rng.integers(3, 25, n),
                "dpkts": rng.integers(2, 20, n),
                "sbytes": rng.integers(150, 4000, n),
                "dbytes": rng.integers(120, 8000, n),
                "rate": rng.uniform(10.0, 900.0, n),
                "sttl": rng.choice([64, 128, 254], n),
                "dttl": rng.choice([64, 128], n),
                "sload": rng.uniform(2000.0, 180000.0, n),
                "dload": rng.uniform(2000.0, 220000.0, n),
                "sloss": rng.integers(0, 3, n),
                "dloss": rng.integers(0, 3, n),
                "sinpkt": rng.uniform(0.2, 40.0, n),
                "dinpkt": rng.uniform(0.2, 40.0, n),
                "sjit": rng.uniform(0.1, 20.0, n),
                "djit": rng.uniform(0.1, 20.0, n),
                "ct_srv_src": rng.integers(8, 50, n),
                "ct_state_ttl": rng.integers(1, 7, n),
                "ct_dst_ltm": rng.integers(8, 50, n),
                "ct_src_dport_ltm": rng.integers(8, 50, n),
            })

        df_cat["attack_cat"] = category
        frames.append(df_cat)

    return pd.concat(frames, ignore_index=True).sample(frac=1.0, random_state=random_state).reset_index(drop=True)


def load_dataset() -> pd.DataFrame:
    csv_path = Path("ml_pipeline/data/UNSW_NB15_training-set.csv")
    if csv_path.exists():
        df = pd.read_csv(csv_path).fillna(0)
        for col in FEATURE_COLUMNS:
            if col not in df.columns:
                df[col] = 0.0
        if "attack_cat" not in df.columns:
            df["attack_cat"] = np.where(df.get("label", 0) == 1, "DoS", "Normal")
        df["attack_cat"] = df["attack_cat"].replace({"": "Normal", "Generic": "Reconnaissance"})
        return df

    print("No local UNSW-NB15 CSV found; generating synthetic flow dataset...")
    return generate_synthetic_flows()


def main() -> None:
    df = load_dataset()
    X = df[FEATURE_COLUMNS].astype(float)

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(df["attack_cat"].astype(str))

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    iso_forest = IsolationForest(
        n_estimators=150,
        contamination=0.2,
        random_state=42,
        n_jobs=-1,
    )
    iso_forest.fit(X_train_scaled)

    xgb_clf = XGBClassifier(
        n_estimators=180,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb_clf.fit(X_train_scaled, y_train)

    y_pred = xgb_clf.predict(X_test_scaled)
    macro_f1 = f1_score(y_test, y_pred, average="macro")
    print(f"Validation Macro F1: {macro_f1:.4f}")
    print(
        classification_report(
            y_test,
            y_pred,
            target_names=[str(c) for c in label_encoder.classes_],
            zero_division=0,
        )
    )

    background_sample = X_train_scaled[:200]
    _ = TreeExplainer(xgb_clf, data=background_sample)

    artifacts_dir = Path("backend/app/ml/artifacts")
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    artifact_bundle = {
        "feature_columns": FEATURE_COLUMNS,
        "scaler": scaler,
        "iso_forest": iso_forest,
        "xgb_clf": xgb_clf,
        "label_encoder": label_encoder,
        "background_sample": background_sample,
        "macro_f1": float(macro_f1),
    }

    out_path = artifacts_dir / "flowsentry_model_v1.joblib"
    joblib.dump(artifact_bundle, out_path)
    print(f"Saved model bundle to {out_path}")


if __name__ == "__main__":
    main()
