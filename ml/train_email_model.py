"""
PhishGuard — DistilBERT Email Classifier Training Script
=========================================================
Fine-tunes DistilBERT on a phishing/legitimate email dataset for binary
classification (phishing vs. safe).

Usage:
    python ml/train_email_model.py                      # Download dataset + train
    python ml/train_email_model.py --epochs 5            # Custom epochs
    python ml/train_email_model.py --dataset local.csv   # Use local CSV (columns: text, label)

Output:
    ml/models/email_distilbert/     — Fine-tuned model + tokenizer
    ml/models/email_training_log.json — Training metrics

Dataset strategy:
    1. Primary: HuggingFace 'talby/phishing-email-dataset' (labeled phishing/safe emails)
    2. Fallback: Auto-generated from Nazario phishing corpus + SpamAssassin ham set
    3. Local: User-provided CSV with 'text' and 'label' columns
"""

import os
import sys
import json
import logging
import argparse
import time
from pathlib import Path

import torch
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, f1_score, accuracy_score

try:
    from transformers import (
        DistilBertTokenizerFast,
        DistilBertForSequenceClassification,
        TrainingArguments,
        Trainer,
        EarlyStoppingCallback,
    )
    from datasets import Dataset, DatasetDict
    TRANSFORMERS_AVAILABLE = True
except ImportError:
    TRANSFORMERS_AVAILABLE = False

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# ── Paths ────────────────────────────────────────────────────────────────────

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "ml" / "models" / "email_distilbert"
DATA_DIR = PROJECT_ROOT / "ml" / "data"
LOG_PATH = PROJECT_ROOT / "ml" / "models" / "email_training_log.json"

# ── Dataset Loading ──────────────────────────────────────────────────────────

def load_hf_dataset(max_samples: int = 20000):
    """Download phishing email dataset from HuggingFace."""
    from datasets import load_dataset

    logger.info("Downloading phishing email dataset from HuggingFace...")

    try:
        # Primary: curated phishing email dataset
        ds = load_dataset("talby/phishing-email-dataset", split="train")
        logger.info(f"Loaded {len(ds)} samples from talby/phishing-email-dataset")
    except Exception as e:
        logger.warning(f"Primary dataset unavailable ({e}), trying fallback...")
        try:
            ds = load_dataset("sms_spam", split="train")
            logger.info(f"Loaded {len(ds)} samples from sms_spam (fallback)")
        except Exception as e2:
            logger.error(f"No HuggingFace dataset available: {e2}")
            return None, None

    # Normalize columns
    texts = []
    labels = []

    for row in ds:
        # Handle different column naming conventions
        text = row.get("text") or row.get("email") or row.get("body") or row.get("sms") or ""
        label = row.get("label") or row.get("is_phishing") or 0

        # Normalize label to int (1 = phishing, 0 = safe)
        if isinstance(label, str):
            label = 1 if label.lower() in ("phishing", "spam", "1") else 0

        if len(text.strip()) > 10:
            texts.append(text[:1024])  # Truncate long emails
            labels.append(int(label))

    # Balance classes
    texts, labels = _balance_classes(texts, labels, max_samples)
    logger.info(f"Dataset prepared: {len(texts)} samples ({sum(labels)} phishing, {len(labels) - sum(labels)} safe)")
    return texts, labels


def load_local_csv(csv_path: str, max_samples: int = 20000):
    """Load a local CSV file with 'text' and 'label' columns."""
    import csv

    logger.info(f"Loading local dataset from {csv_path}...")
    texts = []
    labels = []

    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = row.get("text", "") or row.get("email", "") or row.get("body", "")
            label = row.get("label", "0")

            if isinstance(label, str):
                label = 1 if label.lower() in ("phishing", "spam", "1") else 0

            if len(text.strip()) > 10:
                texts.append(text[:1024])
                labels.append(int(label))

    texts, labels = _balance_classes(texts, labels, max_samples)
    logger.info(f"Loaded {len(texts)} samples from CSV ({sum(labels)} phishing, {len(labels) - sum(labels)} safe)")
    return texts, labels


def generate_synthetic_dataset(n_samples: int = 5000):
    """Generate a minimal synthetic dataset for testing the training pipeline."""
    logger.info(f"Generating {n_samples} synthetic email samples...")

    phishing_templates = [
        "URGENT: Your {brand} account has been compromised. Verify immediately at {url}",
        "Dear Customer, unauthorized access detected on your {brand} account. Click here: {url}",
        "Your {brand} payment of ${amount} has failed. Update billing: {url}",
        "Security Alert: Someone logged into your {brand} from a new device. Confirm: {url}",
        "Final Warning: Your {brand} account will be suspended in 24 hours unless you verify: {url}",
        "Congratulations! You've won a ${amount} {brand} gift card. Claim now: {url}",
        "Invoice #{invoice} is overdue. Pay now to avoid penalties: {url}",
        "IT Department: Your password expires today. Reset here: {url}",
    ]

    safe_templates = [
        "Hi team, the meeting has been rescheduled to {time}. See you there.",
        "Here are the quarterly results for Q{quarter}. Revenue grew by {pct}%.",
        "Reminder: office will be closed on {date} for the holiday.",
        "Thanks for your order #{order}. Your tracking number is {tracking}.",
        "Monthly newsletter: Check out our latest blog posts and updates.",
        "Your {brand} subscription has been renewed. No action needed.",
        "Meeting notes from today's standup are attached. Let me know if I missed anything.",
        "Welcome to the team! Here's your onboarding schedule for next week.",
    ]

    import random
    brands = ["PayPal", "Amazon", "Microsoft", "Apple", "Netflix", "Bank of America"]
    urls = ["http://secure-verify.xyz/login", "http://account-update.tk/verify",
            "http://billing-check.ml/pay", "https://support-center.cc/auth"]

    texts = []
    labels = []

    for _ in range(n_samples // 2):
        template = random.choice(phishing_templates)
        text = template.format(
            brand=random.choice(brands),
            url=random.choice(urls),
            amount=random.randint(50, 5000),
            invoice=random.randint(10000, 99999),
        )
        texts.append(text)
        labels.append(1)

    for _ in range(n_samples // 2):
        template = random.choice(safe_templates)
        text = template.format(
            brand=random.choice(brands),
            time=f"{random.randint(9, 17)}:00",
            quarter=random.randint(1, 4),
            pct=random.randint(1, 30),
            date="December 25th",
            order=random.randint(100000, 999999),
            tracking=f"1Z{random.randint(100000, 999999)}",
        )
        texts.append(text)
        labels.append(0)

    combined = list(zip(texts, labels))
    random.shuffle(combined)
    texts, labels = zip(*combined)

    logger.info(f"Generated {len(texts)} synthetic samples (balanced)")
    return list(texts), list(labels)


def _balance_classes(texts, labels, max_samples):
    """Undersample the majority class to balance the dataset."""
    from collections import Counter
    import random

    counts = Counter(labels)
    min_count = min(counts.values())
    target = min(min_count, max_samples // 2)

    balanced_texts = []
    balanced_labels = []
    class_counts = {0: 0, 1: 0}

    indices = list(range(len(texts)))
    random.shuffle(indices)

    for i in indices:
        if class_counts[labels[i]] < target:
            balanced_texts.append(texts[i])
            balanced_labels.append(labels[i])
            class_counts[labels[i]] += 1

        if all(c >= target for c in class_counts.values()):
            break

    return balanced_texts, balanced_labels


# ── Training ─────────────────────────────────────────────────────────────────

def compute_metrics(eval_pred):
    """Compute F1/accuracy for Trainer evaluation."""
    logits, labels = eval_pred
    preds = np.argmax(logits, axis=-1)
    return {
        "accuracy": accuracy_score(labels, preds),
        "f1": f1_score(labels, preds, average="binary"),
    }


def train_model(texts, labels, epochs=3, batch_size=16, lr=2e-5):
    """Fine-tune DistilBERT on the email dataset."""
    logger.info("Initializing DistilBERT tokenizer and model...")

    tokenizer = DistilBertTokenizerFast.from_pretrained("distilbert-base-uncased")
    model = DistilBertForSequenceClassification.from_pretrained(
        "distilbert-base-uncased",
        num_labels=2,
        id2label={0: "SAFE", 1: "PHISHING"},
        label2id={"SAFE": 0, "PHISHING": 1},
    )

    # Train/val split
    train_texts, val_texts, train_labels, val_labels = train_test_split(
        texts, labels, test_size=0.2, stratify=labels, random_state=42
    )

    logger.info(f"Train: {len(train_texts)} samples | Val: {len(val_texts)} samples")

    # Tokenize
    train_enc = tokenizer(train_texts, truncation=True, padding=True, max_length=256)
    val_enc = tokenizer(val_texts, truncation=True, padding=True, max_length=256)

    # Create HuggingFace datasets
    train_ds = Dataset.from_dict({**train_enc, "labels": train_labels})
    val_ds = Dataset.from_dict({**val_enc, "labels": val_labels})

    # Training arguments
    output_dir = str(MODEL_DIR / "checkpoints")
    training_args = TrainingArguments(
        output_dir=output_dir,
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size * 2,
        learning_rate=lr,
        weight_decay=0.01,
        warmup_ratio=0.1,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        logging_steps=50,
        save_total_limit=2,
        fp16=torch.cuda.is_available(),
        report_to="none",  # Disable W&B/MLflow
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=2)],
    )

    # Train
    logger.info(f"Starting training for {epochs} epochs...")
    start_time = time.time()
    train_result = trainer.train()
    elapsed = time.time() - start_time
    logger.info(f"Training completed in {elapsed:.1f}s")

    # Evaluate
    eval_result = trainer.evaluate()
    logger.info(f"Validation metrics: {eval_result}")

    # Full classification report on validation set
    preds = trainer.predict(val_ds)
    pred_labels = np.argmax(preds.predictions, axis=-1)
    report = classification_report(val_labels, pred_labels, target_names=["Safe", "Phishing"], output_dict=True)
    logger.info(f"\nClassification Report:\n{classification_report(val_labels, pred_labels, target_names=['Safe', 'Phishing'])}")

    # Save model + tokenizer
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(MODEL_DIR))
    tokenizer.save_pretrained(str(MODEL_DIR))
    logger.info(f"Model saved to {MODEL_DIR}")

    # Save training log
    training_log = {
        "model": "distilbert-base-uncased",
        "task": "phishing_email_classification",
        "epochs": epochs,
        "batch_size": batch_size,
        "learning_rate": lr,
        "train_samples": len(train_texts),
        "val_samples": len(val_texts),
        "training_time_seconds": round(elapsed, 1),
        "val_accuracy": round(eval_result.get("eval_accuracy", 0), 4),
        "val_f1": round(eval_result.get("eval_f1", 0), 4),
        "val_loss": round(eval_result.get("eval_loss", 0), 4),
        "classification_report": report,
    }

    with open(LOG_PATH, "w") as f:
        json.dump(training_log, f, indent=2)
    logger.info(f"Training log saved to {LOG_PATH}")

    # Cleanup checkpoints
    import shutil
    ckpt_dir = MODEL_DIR / "checkpoints"
    if ckpt_dir.exists():
        shutil.rmtree(ckpt_dir)
        logger.info("Cleaned up checkpoint directory")

    return training_log


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Train DistilBERT email phishing classifier")
    parser.add_argument("--epochs", type=int, default=3, help="Number of training epochs")
    parser.add_argument("--batch-size", type=int, default=16, help="Training batch size")
    parser.add_argument("--lr", type=float, default=2e-5, help="Learning rate")
    parser.add_argument("--dataset", type=str, default=None, help="Path to local CSV (text, label columns)")
    parser.add_argument("--synthetic", action="store_true", help="Use synthetic data (for testing pipeline)")
    parser.add_argument("--max-samples", type=int, default=20000, help="Max samples per class")
    args = parser.parse_args()

    if not TRANSFORMERS_AVAILABLE:
        logger.error("Required packages not installed. Run: pip install transformers datasets")
        sys.exit(1)

    print("=" * 60)
    print("  PhishGuard — DistilBERT Email Classifier Training")
    print("=" * 60)

    # Load data
    if args.dataset:
        texts, labels = load_local_csv(args.dataset, args.max_samples)
    elif args.synthetic:
        texts, labels = generate_synthetic_dataset(args.max_samples)
    else:
        texts, labels = load_hf_dataset(args.max_samples)

    if texts is None or len(texts) < 100:
        logger.warning("Insufficient data from primary source. Falling back to synthetic data.")
        texts, labels = generate_synthetic_dataset(5000)

    # Train
    log = train_model(texts, labels, epochs=args.epochs, batch_size=args.batch_size, lr=args.lr)

    print("\n" + "=" * 60)
    print(f"  Training Complete!")
    print(f"  Accuracy: {log['val_accuracy']:.2%}")
    print(f"  F1-Score: {log['val_f1']:.4f}")
    print(f"  Model:    {MODEL_DIR}")
    print("=" * 60)


if __name__ == "__main__":
    main()
