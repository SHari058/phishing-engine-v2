import csv
import io
import os
import sys
import zipfile
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.ml.features import FEATURE_NAMES, extract_features
from app.preprocessing.url_processor import preprocess_url


def load_combined_datasets(csv_path: str, phiusiil_zip: str, max_rows: int = 1_200_000) -> tuple[list[str], list[int]]:
    seen: set[str] = set()
    urls: list[str] = []
    labels: list[int] = []

    # 1. Primary dataset: datasets/phishing_urls.csv (1=phishing, 0=benign)
    if os.path.exists(csv_path):
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw_url = (row.get("url") or row.get("URL") or "").strip()
                raw_label = str(row.get("label") or row.get("Label") or "").strip().lower()
                if not raw_url or raw_url in seen:
                    continue
                if raw_label in {"1", "phishing", "malicious", "bad", "true"}:
                    label = 1
                elif raw_label in {"0", "legitimate", "benign", "safe", "good", "false"}:
                    label = 0
                else:
                    continue
                seen.add(raw_url)
                urls.append(raw_url)
                labels.append(label)
                if len(urls) >= max_rows:
                    return urls, labels

    # 2. Secondary dataset: PhiUSIIL UCI Dataset (note: 0=phishing, 1=legitimate -> invert!)
    if os.path.exists(phiusiil_zip):
        with zipfile.ZipFile(phiusiil_zip) as z:
            csv_members = [n for n in z.namelist() if n.endswith(".csv")]
            if csv_members:
                with z.open(csv_members[0]) as bf:
                    reader = csv.DictReader(io.TextIOWrapper(bf, encoding="utf-8", errors="ignore"))
                    for row in reader:
                        raw_url = (row.get("URL") or row.get("url") or "").strip()
                        raw_label = str(row.get("label") or "").strip()
                        if not raw_url or raw_url in seen:
                            continue
                        if raw_label == "0":
                            label = 1  # phishing
                        elif raw_label == "1":
                            label = 0  # legitimate
                        else:
                            continue
                        seen.add(raw_url)
                        urls.append(raw_url)
                        labels.append(label)
                        # Teach model that bare benign domains (without www.) are equally benign
                        if label == 0 and "://www." in raw_url:
                            bare = raw_url.replace("://www.", "://", 1)
                            if bare not in seen:
                                seen.add(bare)
                                urls.append(bare)
                                labels.append(0)
                        if len(urls) >= max_rows:
                            break

    return urls, labels


def evaluate(name: str, model, X_test: np.ndarray, y_test: np.ndarray) -> dict:
    preds = model.predict(X_test)
    probs = model.predict_proba(X_test)[:, 1]
    tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0
    metrics = {
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        "false_positive_rate": round(fpr, 4),
    }
    print(f"[{name}] {metrics}")
    return metrics


def main() -> None:
    csv_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join("datasets", "phishing_urls.csv")
    phiusiil_zip = os.path.expanduser("~/Downloads/phiusiil+phishing+url+dataset.zip")

    urls, labels = load_combined_datasets(csv_path, phiusiil_zip)
    if not urls:
        print("No dataset URLs loaded.")
        sys.exit(1)

    phishing_count = sum(labels)
    benign_count = len(labels) - phishing_count
    print(f"Loaded {len(urls)} unique URLs (phishing={phishing_count}, benign={benign_count})")

    X = np.array([extract_features(preprocess_url(u)) for u in urls], dtype=np.float32)
    y = np.array(labels, dtype=np.int32)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    rf = RandomForestClassifier(
        n_estimators=120, max_depth=22, min_samples_leaf=4, n_jobs=-1, random_state=42
    )
    rf.fit(X_train, y_train)
    rf_metrics = evaluate("RandomForest", rf, X_test, y_test)

    xgb = XGBClassifier(
        n_estimators=360,
        max_depth=8,
        learning_rate=0.08,
        subsample=0.85,
        colsample_bytree=0.85,
        eval_metric="logloss",
        n_jobs=-1,
        random_state=42,
    )
    xgb.fit(X_train, y_train)
    xgb_metrics = evaluate("XGBoost", xgb, X_test, y_test)

    if xgb_metrics["f1"] >= rf_metrics["f1"]:
        best_name, best_model, best_metrics = "xgboost_real_v4", xgb, xgb_metrics
    else:
        best_name, best_model, best_metrics = "random_forest_real_v4", rf, rf_metrics

    importances = {
        name: round(float(val), 6)
        for name, val in zip(FEATURE_NAMES, best_model.feature_importances_)
    }

    os.makedirs("models", exist_ok=True)
    out_path = os.path.join("models", "phishing_best_v1.joblib")
    joblib.dump(
        {
            "model": best_model,
            "version": best_name,
            "metrics": best_metrics,
            "feature_importances": importances,
            "dataset_stats": {
                "total_urls": len(urls),
                "phishing": phishing_count,
                "benign": benign_count,
            },
        },
        out_path,
        compress=3,
    )
    size_mb = os.path.getsize(out_path) / (1024 * 1024)
    print(f"Saved best model ({best_name}) to {out_path} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
