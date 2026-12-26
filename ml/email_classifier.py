"""
PhishGuard — Email Phishing Classifier
========================================
Binary classifier for phishing email detection using fine-tuned DistilBERT.

Model: distilbert-base-uncased fine-tuned on phishing email corpus
    - Trained via: python ml/train_email_model.py
    - Dataset: HuggingFace 'talby/phishing-email-dataset'
    - Output labels: PHISHING / SAFE
    - Saved to: ml/models/email_distilbert/

The fine-tuned DistilBERT model is specifically trained to detect phishing
email patterns including urgency language, credential harvesting attempts,
impersonation tactics, and social engineering cues.
"""

import os
import torch
import logging
from pathlib import Path

try:
    from transformers import AutoTokenizer, AutoModelForSequenceClassification, pipeline
    TRANSFORMERS_AVAILABLE = True
except ImportError:
    TRANSFORMERS_AVAILABLE = False

logger = logging.getLogger(__name__)


class EmailClassifier:
    """
    Email phishing detector using fine-tuned DistilBERT.

    Model: distilbert-base-uncased fine-tuned on phishing email corpus.
        - Trained via: python ml/train_email_model.py
        - Output labels: PHISHING (1) / SAFE (0)

    The model is loaded from the local path ml/models/email_distilbert/.
    If no trained model is found, classification is disabled until training
    is completed.
    """

    def __init__(self, model_path: str = "ml/models/email_distilbert/"):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model_path = Path(model_path)
        self.pipeline = None
        self.model_type = None  # 'distilbert' when loaded

    def load(self) -> bool:
        if not TRANSFORMERS_AVAILABLE:
            logger.warning("Transformers library not available; email classification disabled.")
            return False

        return self._load_distilbert()

    def _load_distilbert(self) -> bool:
        """Load the fine-tuned DistilBERT phishing classifier."""
        try:
            if not self.model_path.exists() or not any(self.model_path.iterdir()):
                logger.warning(
                    "No fine-tuned DistilBERT model found at %s. "
                    "Run 'python ml/train_email_model.py' to train the email classifier.",
                    self.model_path,
                )
                return False

            # Verify the model is actually DistilBERT
            config_path = self.model_path / "config.json"
            if config_path.exists():
                import json
                with open(config_path) as f:
                    config = json.load(f)
                model_type = config.get("model_type", "")
                if model_type != "distilbert":
                    logger.warning(
                        "Model at %s is '%s', not DistilBERT. "
                        "Run 'python ml/train_email_model.py' to train the correct model.",
                        self.model_path, model_type,
                    )
                    return False

            logger.info("Loading fine-tuned DistilBERT email classifier...")
            tokenizer = AutoTokenizer.from_pretrained(str(self.model_path))
            model = AutoModelForSequenceClassification.from_pretrained(str(self.model_path))
            model.to(self.device)
            self.pipeline = pipeline(
                "text-classification",
                model=model,
                tokenizer=tokenizer,
                device=0 if torch.cuda.is_available() else -1,
            )
            self.model_type = "distilbert"
            logger.info("Email classifier loaded: fine-tuned DistilBERT ✓")
            return True

        except Exception as e:
            logger.error(f"Failed to load DistilBERT email classifier: {e}")
            return False

    def predict(self, subject: str, body: str) -> dict:
        if self.pipeline is None:
            return {
                "verdict": "Unknown",
                "confidence": 0.0,
                "intent": "Model not loaded — run 'python ml/train_email_model.py' to train",
            }

        # Truncate to model's max sequence length
        combined_text = f"{subject} \n {body}"[:512]
        if len(combined_text.strip()) < 5:
            return {"verdict": "Safe", "confidence": 1.0, "intent": "Empty input"}

        try:
            result = self.pipeline(combined_text)[0]
            label = result["label"].upper()
            score = float(result["score"])

            # DistilBERT fine-tuned output: PHISHING / SAFE
            if label in ("PHISHING", "LABEL_1"):
                return {
                    "verdict": "Phishing",
                    "confidence": round(score, 4),
                    "intent": "Malicious phishing content detected",
                    "model_used": self.model_type,
                }
            else:
                return {
                    "verdict": "Safe",
                    "confidence": round(score, 4),
                    "intent": "Legitimate email",
                    "model_used": self.model_type,
                }

        except Exception as e:
            logger.error(f"Email inference error: {e}")
            return {"verdict": "Unknown", "confidence": 0.0, "intent": "Inference failed"}
