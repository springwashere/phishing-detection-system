"""
url_classifier.py
==================
XGBoost + Random Forest ensemble for URL phishing classification.

Training:
    python -m ml.url_classifier train          # train from dataset
    python -m ml.url_classifier evaluate       # evaluate saved model

Inference:
    Used by backend/services/ml_service.py — loads the saved .joblib model
    and exposes a .predict(url) method.
"""

import os
import logging
import numpy as np
import pandas as pd
import joblib
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    f1_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler

try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None  # Graceful fallback — RF only

from .feature_extraction import extract_features, get_feature_names

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"
DATA_DIR = BASE_DIR / "data"

MODEL_PATH = MODEL_DIR / "url_model.joblib"
SCALER_PATH = MODEL_DIR / "url_scaler.joblib"
METADATA_PATH = MODEL_DIR / "url_model_metadata.joblib"


# ---------------------------------------------------------------------------
# URLClassifier — inference wrapper
# ---------------------------------------------------------------------------

class URLClassifier:
    """
    Loads a pre-trained ensemble model and provides .predict(url) for
    real-time inference from the backend.
    """

    def __init__(self, model_path: str | Path | None = None):
        self.model = None
        self.scaler = None
        self.feature_names = get_feature_names()
        self._model_path = Path(model_path) if model_path else MODEL_PATH
        self._scaler_path = SCALER_PATH
        self.metadata = {}

    # ── Loading ───────────────────────────────────────────────────────────

    def load(self) -> bool:
        """Load model + scaler from disk. Returns True on success."""
        try:
            if not self._model_path.exists():
                logger.warning("Model file not found at %s", self._model_path)
                return False
            self.model = joblib.load(self._model_path)
            if self._scaler_path.exists():
                self.scaler = joblib.load(self._scaler_path)
            if METADATA_PATH.exists():
                self.metadata = joblib.load(METADATA_PATH)
            logger.info(
                "URLClassifier loaded from %s (accuracy=%.4f)",
                self._model_path,
                self.metadata.get("test_accuracy", -1),
            )
            return True
        except Exception as e:
            logger.error("Failed to load URL model: %s", e)
            return False

    # ── Inference ─────────────────────────────────────────────────────────

    def predict(self, url: str) -> dict:
        """
        Run inference on a single URL.

        Returns:
            {
                "verdict": "Phishing" | "Safe",
                "confidence": float (0–1),
                "features": dict,
                "model_loaded": bool,
            }
        """
        features = extract_features(url)
        feature_values = np.array(list(features.values())).reshape(1, -1)

        if self.model is None:
            # Model not loaded — return features but no verdict
            return {
                "verdict": "Unknown",
                "confidence": 0.0,
                "features": features,
                "model_loaded": False,
            }

        # Scale features if scaler is available
        if self.scaler is not None:
            feature_values = self.scaler.transform(feature_values)

        # predict_proba returns [[p_safe, p_phishing]]
        probas = self.model.predict_proba(feature_values)[0]
        phishing_prob = float(probas[1])
        label = int(self.model.predict(feature_values)[0])

        return {
            "verdict": "Phishing" if label == 1 else "Safe",
            "confidence": round(phishing_prob if label == 1 else 1 - phishing_prob, 4),
            "phishing_probability": round(phishing_prob, 4),
            "features": features,
            "model_loaded": True,
        }

    def predict_batch(self, urls: list[str]) -> list[dict]:
        """Run inference on a batch of URLs."""
        return [self.predict(url) for url in urls]


# ---------------------------------------------------------------------------
# Training pipeline
# ---------------------------------------------------------------------------

def _build_ensemble() -> VotingClassifier:
    """Build the XGBoost + Random Forest soft-voting ensemble."""
    estimators = []

    # Random Forest
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=15,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    estimators.append(("rf", rf))

    # XGBoost (if available)
    if XGBClassifier is not None:
        xgb = XGBClassifier(
            n_estimators=300,
            max_depth=8,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            scale_pos_weight=1,     # Will be overridden below if imbalanced
            eval_metric="logloss",
            use_label_encoder=False,
            random_state=42,
            n_jobs=-1,
        )
        estimators.append(("xgb", xgb))
    else:
        logger.warning("XGBoost not installed — training with Random Forest only")

    ensemble = VotingClassifier(
        estimators=estimators,
        voting="soft",          # Use predicted probabilities
        weights=[1, 2] if len(estimators) == 2 else [1],  # weight XGB higher
    )
    return ensemble


def train_model(
    csv_path: str | Path | None = None,
    test_size: float = 0.2,
) -> dict:
    """
    Train the URL classifier ensemble from a CSV dataset.

    Expected CSV columns:
        - 'url': the raw URL string
        - 'label': 0 = legitimate, 1 = phishing
    OR
        - Pre-extracted feature columns + 'label'

    Returns a dict with training metrics.
    """
    # ── 1. Load data ──────────────────────────────────────────────────
    if csv_path is None:
        csv_path = DATA_DIR / "url_dataset.csv"
    csv_path = Path(csv_path)

    if not csv_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {csv_path}. "
            f"Place a CSV with 'url' and 'label' columns in {DATA_DIR}/"
        )

    logger.info("Loading dataset from %s", csv_path)
    df = pd.read_csv(csv_path)

    if "label" not in df.columns:
        raise ValueError("Dataset must have a 'label' column (0=legitimate, 1=phishing)")

    # ── 2. Feature extraction ─────────────────────────────────────────
    feature_names = get_feature_names()

    if "url" in df.columns:
        logger.info("Extracting features from %d URLs...", len(df))
        feature_rows = []
        bad_indices = []
        for idx, url in enumerate(df["url"]):
            try:
                feats = extract_features(str(url))
                feature_rows.append(feats)
            except Exception as e:
                logger.debug("Skipping row %d: %s", idx, e)
                bad_indices.append(idx)

        feat_df = pd.DataFrame(feature_rows)
        df = df.drop(index=bad_indices).reset_index(drop=True)
        X = feat_df.values
    else:
        # Assume features are already columns in the CSV
        available = [f for f in feature_names if f in df.columns]
        if not available:
            raise ValueError("CSV must contain a 'url' column or pre-extracted feature columns")
        X = df[available].values

    y = df["label"].values.astype(int)

    logger.info("Dataset: %d samples | %d phishing | %d legitimate",
                len(y), int(y.sum()), int(len(y) - y.sum()))

    # ── 3. Train/test split ───────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=42, stratify=y,
    )

    # ── 4. Scale features ─────────────────────────────────────────────
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # ── 5. Build & train ensemble ─────────────────────────────────────
    ensemble = _build_ensemble()

    # Adjust XGBoost scale_pos_weight for class imbalance
    n_pos = int(y_train.sum())
    n_neg = int(len(y_train) - n_pos)
    if XGBClassifier is not None and n_pos > 0:
        ratio = n_neg / n_pos
        for name, est in ensemble.estimators:
            if name == "xgb":
                est.set_params(scale_pos_weight=ratio)

    logger.info("Training ensemble...")
    ensemble.fit(X_train_scaled, y_train)

    # ── 6. Evaluate ───────────────────────────────────────────────────
    y_pred = ensemble.predict(X_test_scaled)
    y_proba = ensemble.predict_proba(X_test_scaled)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_proba)
    report = classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"])
    cm = confusion_matrix(y_test, y_pred)

    # Cross-validation score
    cv_scores = cross_val_score(ensemble, X_train_scaled, y_train, cv=5, scoring="f1")

    logger.info("\n%s", report)
    logger.info("Accuracy : %.4f", accuracy)
    logger.info("F1-Score : %.4f", f1)
    logger.info("ROC-AUC  : %.4f", roc_auc)
    logger.info("CV F1    : %.4f (+/-%.4f)", cv_scores.mean(), cv_scores.std())
    logger.info("Confusion Matrix:\n%s", cm)

    # ── 7. Save model + scaler ────────────────────────────────────────
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(ensemble, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    metadata = {
        "test_accuracy": float(accuracy),
        "test_f1": float(f1),
        "test_roc_auc": float(roc_auc),
        "cv_f1_mean": float(cv_scores.mean()),
        "cv_f1_std": float(cv_scores.std()),
        "n_train": len(y_train),
        "n_test": len(y_test),
        "n_phishing": int(y.sum()),
        "n_legitimate": int(len(y) - y.sum()),
        "feature_names": feature_names,
        "confusion_matrix": cm.tolist(),
    }
    joblib.dump(metadata, METADATA_PATH)

    logger.info("Model saved to %s", MODEL_PATH)
    logger.info("Scaler saved to %s", SCALER_PATH)

    return metadata


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    import argparse
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    parser = argparse.ArgumentParser(description="PhishGuard URL Classifier")
    sub = parser.add_subparsers(dest="command")

    # train
    train_parser = sub.add_parser("train", help="Train the URL classifier")
    train_parser.add_argument(
        "--data", type=str, default=None,
        help="Path to CSV dataset (default: ml/data/url_dataset.csv)",
    )

    # evaluate
    sub.add_parser("evaluate", help="Evaluate the saved model on a URL")

    # predict
    predict_parser = sub.add_parser("predict", help="Predict a single URL")
    predict_parser.add_argument("url", type=str, help="URL to classify")

    args = parser.parse_args()

    if args.command == "train":
        metrics = train_model(csv_path=args.data)
        print("\n[OK] Training complete!")
        print(f"   Accuracy : {metrics['test_accuracy']:.4f}")
        print(f"   F1-Score : {metrics['test_f1']:.4f}")
        print(f"   ROC-AUC  : {metrics['test_roc_auc']:.4f}")

    elif args.command == "predict":
        clf = URLClassifier()
        if not clf.load():
            print("[ERROR] No trained model found. Run 'train' first.")
            sys.exit(1)
        result = clf.predict(args.url)
        print(f"\n[?] URL     : {args.url}")
        print(f"   Verdict : {result['verdict']}")
        print(f"   Conf.   : {result['confidence']:.2%}")
        print(f"   P(phish): {result['phishing_probability']:.4f}")

    elif args.command == "evaluate":
        clf = URLClassifier()
        if not clf.load():
            print("[ERROR] No trained model found. Run 'train' first.")
            sys.exit(1)
        print(f"Model metadata: {clf.metadata}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
