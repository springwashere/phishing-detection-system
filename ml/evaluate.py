import os
import sys
import json
import logging
import argparse
import joblib
import numpy as np
import pandas as pd
from pathlib import Path

# Try to wrap graphics cleanly handling server headless
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    f1_score, roc_auc_score, precision_score, recall_score
)

# Insert project context properly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import shap
except ImportError:
    shap = None

from ml.url_classifier import URLClassifier, MODEL_PATH, SCALER_PATH, DATA_DIR
from ml.feature_extraction import get_feature_names

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

def get_test_data(csv_path=None, test_size=0.2):
    if csv_path is None:
        csv_path = DATA_DIR / "url_dataset.csv"
    csv_path = Path(csv_path)

    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found at {csv_path}. Cannot evaluate.")

    df = pd.read_csv(csv_path)
    if "label" not in df.columns:
        raise ValueError("Dataset must have a 'label' column mapping 0/1")

    feature_names = get_feature_names()
    
    # Analyze if the CSV acts entirely via feature map natively
    available = [f for f in feature_names if f in df.columns]
    
    if len(available) == len(feature_names):
        X = df[feature_names].values
        y = df["label"].values.astype(int)
    else:
        from ml.feature_extraction import extract_features
        logger.info("Extracting features actively from URL list...")
        feature_rows = []
        bad_indices = []
        for idx, url in enumerate(df["url"]):
            try:
                feats = extract_features(str(url))
                feature_rows.append(feats)
            except Exception:
                bad_indices.append(idx)
        
        feat_df = pd.DataFrame(feature_rows)
        df_clean = df.drop(index=bad_indices).reset_index(drop=True)
        
        X = feat_df[feature_names].values
        y = df_clean["label"].values.astype(int)

    # Identical global random_state split securing evaluation map guarantees matching train logic
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=42, stratify=y,
    )
    return X_test, y_test, feature_names


def evaluate_model(csv_path=None) -> dict:
    logger.info("Loading model and scaler for structured evaluation...")
    if not MODEL_PATH.exists() or not SCALER_PATH.exists():
        raise FileNotFoundError("Model/Scaler missing. Requires Python training stage completed.")

    ensemble = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    logger.info("Generating test dataset segment...")
    X_test, y_test, _ = get_test_data(csv_path)
    X_test_scaled = scaler.transform(X_test)

    logger.info("Invoking Model Engine Predication...")
    y_pred = ensemble.predict(X_test_scaled)
    y_proba = ensemble.predict_proba(X_test_scaled)[:, 1]

    acc = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc = roc_auc_score(y_test, y_proba)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred)

    print("\n============================================================")
    print("  CLASSIFICATION REPORT")
    print("============================================================")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))
    
    print("\n  METRICS")
    print(f"  Accuracy  : {acc:.4f}")
    print(f"  F1-Score  : {f1:.4f}")
    print(f"  Precision : {prec:.4f}")
    print(f"  Recall    : {rec:.4f}")
    print(f"  ROC-AUC   : {roc:.4f}")
    print(f"  Confusion Matrix:\n{cm}")

    plt.figure(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["Legitimate", "Phishing"], yticklabels=["Legitimate", "Phishing"])
    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    plt.title('Evaluation Confusion Matrix')
    cm_path = MODEL_PATH.parent / "confusion_matrix.png"
    plt.tight_layout()
    plt.savefig(cm_path)
    plt.close()
    logger.info(f"Saved confusion matrix graphical block to {cm_path}")

    return {
        "accuracy": float(acc),
        "f1": float(f1),
        "precision": float(prec),
        "recall": float(rec),
        "roc_auc": float(roc),
        "confusion_matrix": cm.tolist()
    }


def explain_with_shap(n_samples=200):
    if shap is None:
        logger.error("SHAP module unavailable natively. Attempting graceful decay.")
        return {}

    logger.info("Initiating local SHAP global breakdown mapping...")
    if not MODEL_PATH.exists() or not SCALER_PATH.exists():
        raise FileNotFoundError("Model block empty.")

    ensemble = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    logger.info(f"Slicing exactly {n_samples} samples spanning exact validation sets natively...")
    X_test, y_test, feature_names = get_test_data()
    
    if len(X_test) > n_samples:
        X_sample = X_test[:n_samples]
    else:
        X_sample = X_test

    X_sample_scaled = scaler.transform(X_sample)

    logger.info("Extracting internal XGBoost branch...")
    try:
        xgb_model = ensemble.named_estimators_['xgb']
    except KeyError:
        logger.warning("XGBoost absent tracking. Cannot use TreeExplainer via random forests efficiently.")
        return {}

    logger.info("Calculating comprehensive TreeExplainer vectors (Hold...)")
    explainer = shap.TreeExplainer(xgb_model)
    shap_values = explainer.shap_values(X_sample_scaled)
    
    if isinstance(shap_values, list):
        target_shap = shap_values[1] if len(shap_values) > 1 else shap_values[0]
    else:
        target_shap = shap_values

    # Plot SHAP
    plt.figure()
    shap.summary_plot(target_shap, X_sample_scaled, feature_names=feature_names, show=False)
    shap_path = MODEL_PATH.parent / "shap_summary.png"
    plt.tight_layout()
    plt.savefig(shap_path)
    plt.close()
    logger.info(f"Saved global SHAP summary bar chart array to {shap_path}")

    # Process Feature Averages ranking
    mean_abs_shap = np.abs(target_shap).mean(axis=0)
    feature_importance = {name: float(val) for name, val in zip(feature_names, mean_abs_shap)}
    top_10 = dict(sorted(feature_importance.items(), key=lambda item: item[1], reverse=True)[:10])
        
    logger.info(f"Top 10 Global SHAP features:\\n{json.dumps(top_10, indent=2)}")
    return top_10


def main():
    parser = argparse.ArgumentParser(description="Evaluate URL classifier natively mapped to models via pipeline parameters.")
    parser.add_argument("--metrics", action="store_true", help="Print matrices across exact identical testing blocks natively.")
    parser.add_argument("--shap", action="store_true", help="Build integrated graphics arrays natively matching ML logic boundaries.")
    args = parser.parse_args()

    if not args.metrics and not args.shap:
        parser.print_help()
        sys.exit(1)

    if args.metrics or args.shap:
        evaluate_model()

    if args.shap:
        explain_with_shap()

if __name__ == "__main__":
    main()
