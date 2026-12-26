import sys
from pathlib import Path
import json
import logging
from datetime import datetime, timezone, timedelta

# Ensure project root is on sys.path for cross-module imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

logger = logging.getLogger(__name__)

from ml.url_classifier import train_model, DATA_DIR

class ContinuousLearningPipeline:
    def __init__(self):
        self.quarantine_path = DATA_DIR / "quarantine_buffer.json"
        
    def _load_quarantine(self):
        if not self.quarantine_path.exists():
            return []
        try:
            with open(self.quarantine_path, "r") as f:
                return json.load(f)
        except Exception:
            return []

    def _save_quarantine(self, data):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with open(self.quarantine_path, "w") as f:
            json.dump(data, f, indent=4)

    def add_sample(self, url: str, label: int, source: str, confidence: float):
        """Add a candidate sample to the quarantine buffer for later validation."""
        data = self._load_quarantine()
        data.append({
            "url": url,
            "label": label,
            "source": source,
            "confidence": confidence,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })
        self._save_quarantine(data)
        logger.info(f"Added sample to quarantine: {url} (label={label}, source={source})")

    def validate_quarantine_buffer(self) -> list[dict]:
        """Filter quarantine buffer through anti-poisoning validation gates."""
        data = self._load_quarantine()
        valid = []
        for d in data:
            # User-submitted reports require high confidence to prevent mass-poisoning attacks
            is_user = d.get("source") == "user"
            conf = d.get("confidence", 0)
            
            if is_user and conf < 0.85:
                continue
            
            # Threat intel and sandbox sources are trusted — skip extra validation
            valid.append(d)
        return valid

    def trigger_retrain(self, min_new_samples: int = 500) -> bool:
        """Merge validated samples into dataset and retrain if threshold is met."""
        valid_samples = self.validate_quarantine_buffer()
        if len(valid_samples) < min_new_samples:
            logger.info(f"Retrain skipped: {len(valid_samples)}/{min_new_samples} validated samples (below threshold).")
            return False
            
        logger.info(f"Starting model retrain with {len(valid_samples)} validated samples.")
        
        csv_path = DATA_DIR / "url_dataset.csv"
        import pandas as pd
        if csv_path.exists():
            df = pd.read_csv(csv_path)
        else:
            df = pd.DataFrame(columns=["url", "label"])
            
        new_df = pd.DataFrame(valid_samples)[["url", "label"]]
        df = pd.concat([df, new_df], ignore_index=True)
        df = df.drop_duplicates(subset=["url"], keep="last")
        df.to_csv(csv_path, index=False)
        
        # Run training pipeline
        train_model(csv_path=csv_path)
        
        # Clear consumed quarantine buffer
        self._save_quarantine([])
        
        # Hot-swap the updated model into the live ML service
        from backend.services.ml_service import ml_service
        import asyncio
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(ml_service.load_models())
            logger.info("Hot-swapping updated model weights into live ML service.")
        except RuntimeError:
            pass
            
        return True

    async def retrospective_validate(self):
        """Cross-reference recent 'Safe' verdicts against current threat intel feeds to discover false negatives."""
        logger.info("Running retrospective threat intel validation...")
        from backend.database import get_db
        from backend.services.threat_intel import threat_intel_service
        
        seven_days_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        
        async with get_db() as db:
            cursor = await db.execute(
                "SELECT target FROM scan_logs WHERE verdict = 'Safe' AND created_at >= ?",
                (seven_days_ago,)
            )
            rows = await cursor.fetchall()
            
        urls_to_check = [row[0] for row in rows]
        matched_count = 0
        
        for url in urls_to_check:
            try:
                # Check if a previously-safe URL now appears in threat intel feeds
                result = await threat_intel_service.check(url)
                if result.get("matched", False):
                    # Previously safe but now flagged — add as false negative for retraining
                    self.add_sample(url, label=1, source="threat_intel", confidence=1.0)
                    matched_count += 1
            except Exception as e:
                logger.warning(f"Retrospective check failed for {url}: {e}")
                
        logger.info(f"Retrospective validation complete: discovered {matched_count} new threat matches.")

continuous_learning = ContinuousLearningPipeline()
