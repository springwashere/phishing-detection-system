"""
train_and_evaluate.py
=====================
Full pipeline: download real-world phishing + legitimate data,
train the XGBoost + Random Forest ensemble, evaluate thoroughly,
and write a comprehensive report.

Usage:
    py train_and_evaluate.py
    py train_and_evaluate.py --phishing-cap 15000 --legit-cap 15000
"""

import os
import sys
import io
import time
import json
import logging
import datetime
import traceback
import numpy as np
import pandas as pd
from pathlib import Path
from collections import Counter

# Ensure UTF-8 output on Windows
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.stderr.reconfigure(encoding='utf-8', errors='replace')

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from ml.feature_extraction import extract_features, get_feature_names
from ml.url_classifier import train_model, URLClassifier, MODEL_PATH, SCALER_PATH, METADATA_PATH

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

DATA_DIR = PROJECT_ROOT / "ml" / "data"
REPORT_PATH = PROJECT_ROOT / "training_report.md"


# ---------------------------------------------------------------------------
# Import download functions from train_url_model.py
# ---------------------------------------------------------------------------
from train_url_model import (
    collect_phishing_urls,
    download_tranco,
    _tranco_to_urls,
    _file_age_hours,
)


def build_fresh_dataset(phishing_cap: int = 15000, legit_cap: int = 15000):
    """Download fresh real-world data and build a balanced dataset."""

    print("\n" + "=" * 60)
    print("  STEP 1: Downloading Real-World Data")
    print("=" * 60 + "\n")

    data_sources = {}

    # 1. Phishing URLs
    phish_urls = collect_phishing_urls()
    total_phish_available = len(phish_urls)

    if len(phish_urls) > phishing_cap:
        rng = np.random.default_rng(42)
        phish_urls = list(rng.choice(phish_urls, size=phishing_cap, replace=False))

    phishing_df = pd.DataFrame({"url": phish_urls, "label": 1})

    # Track sources
    # Check which caches exist
    for src_name, src_file in [
        ("Phishing.Database (GitHub)", "phishing_db_active.txt"),
        ("OpenPhish (Community Feed)", "openphish_feed.txt"),
        ("PhishTank", "phishtank_raw.csv"),
    ]:
        p = DATA_DIR / src_file
        if p.exists():
            if src_file.endswith(".csv"):
                count = len(pd.read_csv(p))
            else:
                count = sum(1 for line in p.read_text(encoding='utf-8', errors='replace').splitlines() if line.strip())
            data_sources[src_name] = count

    # 2. Legitimate URLs from Tranco
    n_legit_domains = max(len(phish_urls) // 2, 5000)
    legit_df = download_tranco(n_domains=n_legit_domains)

    if len(legit_df) > legit_cap:
        legit_df = legit_df.sample(n=legit_cap, random_state=42).reset_index(drop=True)

    total_legit_available = len(legit_df)

    # 3. Balance 1:1
    target_size = min(len(phishing_df), len(legit_df))
    phishing_df = phishing_df.sample(n=target_size, random_state=42).reset_index(drop=True)
    legit_df = legit_df.sample(n=target_size, random_state=42).reset_index(drop=True)

    data_sources["Tranco Top 1M (Legitimate)"] = total_legit_available

    combined = pd.concat([phishing_df, legit_df], ignore_index=True)
    combined = combined.sample(frac=1, random_state=42).reset_index(drop=True)

    # Save
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = DATA_DIR / "url_dataset.csv"
    combined.to_csv(csv_path, index=False)

    n_phish = int((combined["label"] == 1).sum())
    n_legit = int((combined["label"] == 0).sum())

    print(f"\n  Dataset built: {len(combined)} total ({n_phish} phishing, {n_legit} legitimate)")
    print(f"  Saved to: {csv_path}")

    return combined, data_sources, total_phish_available, total_legit_available


def train_ensemble(csv_path):
    """Train the model and return metrics."""
    print("\n" + "=" * 60)
    print("  STEP 2: Training XGBoost + Random Forest Ensemble")
    print("=" * 60 + "\n")

    start_time = time.time()
    metrics = train_model(csv_path=csv_path)
    elapsed = time.time() - start_time
    metrics["training_time_seconds"] = round(elapsed, 2)

    print(f"\n  Training completed in {elapsed:.1f}s")
    return metrics


def run_test_predictions(test_urls=None):
    """Load the trained model and run predictions on test URLs."""
    print("\n" + "=" * 60)
    print("  STEP 3: Test Predictions")
    print("=" * 60 + "\n")

    clf = URLClassifier()
    if not clf.load():
        print("  [ERROR] Model not found!")
        return []

    if test_urls is None:
        test_urls = [
            # Clearly legitimate
            "https://www.google.com/search?q=weather",
            "https://github.com/torvalds/linux",
            "https://www.amazon.com/dp/B08N5WRWNW",
            "https://en.wikipedia.org/wiki/Machine_learning",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://stackoverflow.com/questions/tagged/python",
            "https://www.microsoft.com/en-us/windows",
            "https://www.reddit.com/r/programming",
            # Clearly phishing-looking
            "http://192.168.1.1/login/verify.php",
            "http://paypal-secure-login.xyz/signin?token=abc123",
            "http://xyzrandomchars123456.tk/wp-content/login.php",
            "http://apple.com@evil-site.buzz/verify/account",
            "http://secure-banking-update.top/login.html",
            "http://micr0soft-verify.click/account/restore",
            "http://netlfix-billing.icu/update-payment",
            "http://amaz0n-security.ga/confirm-identity",
            # Edge cases
            "https://login.microsoftonline.com/common/oauth2",
            "https://accounts.google.com/signin/v2/identifier",
            "http://localhost:8000/api/docs",
            "https://bit.ly/3xYzAbC",
        ]

    results = []
    for url in test_urls:
        result = clf.predict(url)
        result["url"] = url
        results.append(result)

        verdict = result["verdict"]
        conf = result["confidence"]
        marker = "[SAFE]" if verdict == "Safe" else "[PHISH]"
        print(f"  {marker:>7} ({conf:>6.2%}) | {url[:65]}")

    return results


def generate_report(
    dataset_df, data_sources, metrics, test_results,
    total_phish_available, total_legit_available
):
    """Generate a comprehensive markdown training report."""
    print("\n" + "=" * 60)
    print("  STEP 4: Generating Report")
    print("=" * 60 + "\n")

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    feature_names = get_feature_names()

    # Confusion matrix breakdown
    cm = metrics.get("confusion_matrix", [[0, 0], [0, 0]])
    tn, fp = cm[0][0], cm[0][1]
    fn, tp = cm[1][0], cm[1][1]

    # Model info
    try:
        import xgboost
        xgb_version = xgboost.__version__
    except ImportError:
        xgb_version = "Not installed"

    import sklearn
    sklearn_version = sklearn.__version__

    report = f"""# URL Classifier Training Report

**Generated:** {now}
**Training Time:** {metrics.get('training_time_seconds', 'N/A')}s

---

## Data Sources (Real-World)

| Source | URLs Available | Type |
|---|---|---|
"""
    for src, count in data_sources.items():
        src_type = "Phishing" if "Phishing" in src or "Phish" in src or "OpenPhish" in src else "Legitimate"
        report += f"| {src} | {count:,} | {src_type} |\n"

    report += f"""
**Total phishing URLs available:** {total_phish_available:,}
**Total legitimate URLs available:** {total_legit_available:,}

### Final Training Dataset

| Metric | Value |
|---|---|
| Total samples | {len(dataset_df):,} |
| Phishing samples | {int((dataset_df['label'] == 1).sum()):,} |
| Legitimate samples | {int((dataset_df['label'] == 0).sum()):,} |
| Class balance | 1:1 (balanced) |
| Train/Test split | 80/20 (stratified) |
| Training samples | {metrics['n_train']:,} |
| Test samples | {metrics['n_test']:,} |

---

## Model Architecture

| Component | Details |
|---|---|
| Ensemble type | Soft Voting Classifier |
| Model 1 | **XGBoost** (n_estimators=300, max_depth=8, lr=0.05) |
| Model 2 | **Random Forest** (n_estimators=200, max_depth=15) |
| Ensemble weights | XGBoost=2, Random Forest=1 |
| Feature scaler | StandardScaler |
| Number of features | {len(feature_names)} |
| scikit-learn version | {sklearn_version} |
| XGBoost version | {xgb_version} |

### Features Used ({len(feature_names)} total)

| # | Feature | Description |
|---|---|---|
"""
    feature_descriptions = {
        "url_length": "Total URL character count",
        "hostname_length": "Hostname character count",
        "path_length": "Path character count",
        "query_length": "Query string character count",
        "dot_count": "Number of dots in URL",
        "hyphen_count": "Number of hyphens in URL",
        "at_symbol": "Contains @ symbol (userinfo abuse)",
        "special_char_count": "Count of ?&=#%!~ characters",
        "digit_count": "Number of digits in URL",
        "digit_ratio": "Ratio of digits to hostname length",
        "subdomain_count": "Number of subdomains",
        "is_https": "Uses HTTPS protocol",
        "has_ip_address": "Hostname is an IP address",
        "path_depth": "Directory nesting depth in path",
        "has_double_slash_redir": "Double-slash redirect in path",
        "domain_entropy": "Shannon entropy of hostname",
        "path_entropy": "Shannon entropy of path",
        "suspicious_keyword_count": "Count of phishing keywords found",
        "is_suspicious_tld": "Uses a suspicious TLD (.xyz, .tk, etc.)",
        "is_homoglyph": "Contains homoglyph/non-ASCII characters",
        "is_shortener": "Is a known URL shortener domain",
        "has_data_uri": "Uses data: or javascript: scheme",
        "has_base64_segment": "Contains Base64-encoded segment",
    }

    for i, feat in enumerate(feature_names, 1):
        desc = feature_descriptions.get(feat, "")
        report += f"| {i} | `{feat}` | {desc} |\n"

    report += f"""
---

## Performance Metrics

### Overall Results

| Metric | Score | Target |
|---|---|---|
| **Accuracy** | {metrics['test_accuracy']:.4f} ({metrics['test_accuracy']:.2%}) | >95% |
| **F1-Score** | {metrics['test_f1']:.4f} ({metrics['test_f1']:.2%}) | >93% |
| **ROC-AUC** | {metrics['test_roc_auc']:.4f} ({metrics['test_roc_auc']:.2%}) | >95% |
| **CV F1 (5-fold)** | {metrics['cv_f1_mean']:.4f} +/-{metrics['cv_f1_std']:.4f} | - |

### Confusion Matrix

|  | Predicted Legitimate | Predicted Phishing |
|---|---|---|
| **Actual Legitimate** | {tn:,} (TN) | {fp:,} (FP) |
| **Actual Phishing** | {fn:,} (FN) | {tp:,} (TP) |

- **False Positive Rate:** {fp/(fp+tn):.4f} ({fp/(fp+tn):.2%}) -- Legitimate URLs flagged as phishing
- **False Negative Rate:** {fn/(fn+tp):.4f} ({fn/(fn+tp):.2%}) -- Phishing URLs missed
- **Precision:** {tp/(tp+fp):.4f} if {tp+fp} > 0 else N/A
- **Recall:** {tp/(tp+fn):.4f} if {tp+fn} > 0 else N/A

### Accuracy Assessment

"""
    accuracy = metrics['test_accuracy']
    if accuracy >= 0.98:
        report += "> [!WARNING]\n> Accuracy is extremely high (>98%). While real-world phishing URLs do have very distinct patterns, watch for overfitting on specific data source patterns.\n\n"
    elif accuracy >= 0.95:
        report += "> [!TIP]\n> Accuracy meets the >95% target. Model is performing well on real-world data.\n\n"
    else:
        report += f"> [!IMPORTANT]\n> Accuracy ({accuracy:.2%}) is below the 95% target. Consider: more diverse training data, additional features, or hyperparameter tuning.\n\n"

    report += f"""---

## Test Predictions

| URL | Verdict | Confidence | P(Phishing) |
|---|---|---|---|
"""
    for r in test_results:
        url_display = r["url"][:55] + "..." if len(r["url"]) > 55 else r["url"]
        verdict_icon = "SAFE" if r["verdict"] == "Safe" else "PHISH"
        report += f"| `{url_display}` | {verdict_icon} | {r['confidence']:.2%} | {r.get('phishing_probability', 'N/A')} |\n"

    report += f"""
---

## Model Files

| File | Path |
|---|---|
| Ensemble model | `{MODEL_PATH}` |
| Feature scaler | `{SCALER_PATH}` |
| Metadata | `{METADATA_PATH}` |
| Training dataset | `{DATA_DIR / 'url_dataset.csv'}` |

---

## Notes

- **No synthetic data** was used. All phishing URLs come from real-world threat feeds.
- Legitimate URLs are generated from **Tranco Top 1M** domains with realistic path variations.
- The model uses **soft voting** to combine XGBoost and Random Forest probabilities.
- XGBoost is weighted 2x vs Random Forest 1x in the ensemble.
- Feature extraction is purely lexical (no network calls) for <50ms inference speed.
"""

    REPORT_PATH.write_text(report, encoding="utf-8")
    print(f"  Report saved to: {REPORT_PATH}")
    return report


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    import argparse
    parser = argparse.ArgumentParser(description="Train & Evaluate URL Classifier")
    parser.add_argument("--phishing-cap", type=int, default=15000)
    parser.add_argument("--legit-cap", type=int, default=15000)
    args = parser.parse_args()

    try:
        # Step 1: Build dataset
        dataset_df, data_sources, total_phish, total_legit = build_fresh_dataset(
            phishing_cap=args.phishing_cap,
            legit_cap=args.legit_cap,
        )

        # Step 2: Train
        csv_path = DATA_DIR / "url_dataset.csv"
        metrics = train_ensemble(csv_path)

        # Step 3: Test predictions
        test_results = run_test_predictions()

        # Step 4: Generate report
        report = generate_report(
            dataset_df, data_sources, metrics, test_results,
            total_phish, total_legit,
        )

        print("\n" + "=" * 60)
        print("  ALL DONE!")
        print("=" * 60)
        print(f"  Model:  {MODEL_PATH}")
        print(f"  Report: {REPORT_PATH}")
        print(f"  Accuracy:  {metrics['test_accuracy']:.4f}")
        print(f"  F1-Score:  {metrics['test_f1']:.4f}")
        print(f"  ROC-AUC:   {metrics['test_roc_auc']:.4f}")
        print("=" * 60 + "\n")

    except Exception as e:
        print(f"\n[FATAL ERROR] {e}")
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
