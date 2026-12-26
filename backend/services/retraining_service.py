import logging
import json

try:
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
    APSCHEDULER_AVAILABLE = True
except ImportError:
    APSCHEDULER_AVAILABLE = False

from ml.continuous_learning import continuous_learning
from ml.evaluate import evaluate_model
from backend.database import get_db

logger = logging.getLogger(__name__)

class RetrainingService:
    def __init__(self):
        self.scheduler = AsyncIOScheduler() if APSCHEDULER_AVAILABLE else None
        
    def start(self):
        if not APSCHEDULER_AVAILABLE:
            logger.warning("APScheduler not installed. Scheduled retraining jobs disabled.")
            return
            
        # Every 6 hours: cross-reference past 'Safe' verdicts against threat intel feeds
        self.scheduler.add_job(
            self._retrospective_validate_job, 
            'interval', 
            hours=6,
            id='pg_retrospective',
            replace_existing=True
        )
        
        # Every 24 hours: check if quarantine buffer has enough samples to trigger retraining
        self.scheduler.add_job(
            self._trigger_retrain_job, 
            'interval', 
            hours=24,
            id='pg_retraining',
            replace_existing=True
        )
        
        # Weekly: evaluate model performance and log metrics
        self.scheduler.add_job(
            self._evaluate_model_job,
            'interval',
            days=7,
            id='pg_evaluation',
            replace_existing=True
        )
        
        self.scheduler.start()
        logger.info("Continuous learning scheduler started.")

    def stop(self):
        if self.scheduler:
            self.scheduler.shutdown()
            logger.info("Continuous learning scheduler stopped.")

    async def _retrospective_validate_job(self):
        logger.info("Running 6-hour retrospective threat intel validation...")
        try:
            await continuous_learning.retrospective_validate()
        except Exception as e:
            logger.error(f"Retrospective validation failed: {e}")

    async def _trigger_retrain_job(self):
        logger.info("Running 24-hour retrain threshold check...")
        try:
            import asyncio
            # train_model is blocking (CPU-bound), run in thread pool
            await asyncio.to_thread(continuous_learning.trigger_retrain, 500)
        except Exception as e:
            logger.error(f"Retraining job failed: {e}")

    async def _evaluate_model_job(self):
        logger.info("Running weekly model evaluation benchmark...")
        try:
            import asyncio
            metrics = await asyncio.to_thread(evaluate_model)
            
            async with get_db() as db:
                await db.execute(
                    "CREATE TABLE IF NOT EXISTS model_metrics_log (id INTEGER PRIMARY KEY, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, metrics JSON)"
                )
                await db.execute(
                    "INSERT INTO model_metrics_log (metrics) VALUES (?)",
                    (json.dumps(metrics),)
                )
                await db.commit()
            logger.info("Evaluation metrics saved to database.")
        except Exception as e:
            logger.error(f"Model evaluation job failed: {e}")

retraining_service = RetrainingService()
