from fastapi import APIRouter, HTTPException
from ..models.schemas import ListEntry
from ..services.db_service import db_service
import logging

logger = logging.getLogger(__name__)

router = APIRouter()

@router.post("/whitelist")
async def add_whitelist(entry: ListEntry):
    entry.list_type = "whitelist"
    await db_service.add_to_list(entry)
    return {"message": f"Added {entry.domain} to whitelist"}

@router.delete("/whitelist/{domain:path}")
async def remove_whitelist(domain: str):
    success = await db_service.remove_from_list(domain, "whitelist")
    if not success:
        raise HTTPException(status_code=404, detail="Domain not found in whitelist")
    return {"message": f"Removed {domain} from whitelist"}

@router.get("/whitelist")
async def get_whitelist():
    return await db_service.get_list("whitelist")

@router.post("/blacklist")
async def add_blacklist(entry: ListEntry):
    entry.list_type = "blacklist"
    await db_service.add_to_list(entry)
    return {"message": f"Added {entry.domain} to blacklist"}

@router.delete("/blacklist/{domain:path}")
async def remove_blacklist(domain: str):
    success = await db_service.remove_from_list(domain, "blacklist")
    if not success:
        raise HTTPException(status_code=404, detail="Domain not found in blacklist")
    return {"message": f"Removed {domain} from blacklist"}

@router.get("/blacklist")
async def get_blacklist():
    return await db_service.get_list("blacklist")
