from fastapi import APIRouter
from pydantic import BaseModel
from ..services.sandbox_service import sandbox_service
from ..services.db_service import db_service
import logging

logger = logging.getLogger(__name__)

router = APIRouter()

class SandboxRequest(BaseModel):
    url: str

@router.post("/sandbox-check")
async def sandbox_check(req: SandboxRequest):
    result = await sandbox_service.analyze(req.url)
    
    # Also updates the scan log in db_service with sandbox verdict if flagged
    if not result.get("error"):
        flagged = result.get("has_password_form") or result.get("has_hidden_iframe") or result.get("suspicious_dialogs", 0) > 0
        if flagged:
            try:
                # Update database directly modifying verdict down to Phishing BLOCK
                await db_service.update_scan_sandbox_verdict(req.url, "Phishing", "BLOCK")
                logger.info(f"Sandbox flagged URL: {req.url}. Updated DB scan logs to BLOCK.")
            except Exception as e:
                logger.error(f"Failed to update sandbox DB log: {e}")
                
    return result
