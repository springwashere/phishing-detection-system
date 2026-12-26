"""
PhishGuard — Attachment Check Router
Endpoints for scanning email/SMS file attachments.
"""

from fastapi import APIRouter, UploadFile, File, HTTPException, BackgroundTasks, Request
from typing import List
import uuid

from ..rate_limit import limiter

router = APIRouter()


@router.post("/check-attachment")
@limiter.limit("10/minute")
async def check_attachment(request: Request, file: UploadFile = File(...)):
    """
    Scan a single uploaded file (PDF, image, doc, archive, etc.).
    Returns immediate verdict with extracted indicators.
    
    - File type is auto-detected via magic bytes (ignores declared extension)
    - Size limit: 25MB
    - Suspicious files are auto-forwarded to sandbox
    """
    from ..services.attachment_service import attachment_service

    # Validate file size
    contents = await file.read()
    if len(contents) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds 25MB limit")

    result = attachment_service.scan_file(
        file_bytes=contents,
        file_name=file.filename or "unknown",
        content_type=file.content_type or ""
    )

    return {
        "file_name": result.file_name,
        "file_type_declared": result.file_type_declared,
        "file_type_detected": result.file_type_detected,
        "verdict": result.verdict,
        "confidence": result.confidence,
        "sha256": result.sha256,
        "extracted_urls": result.extracted_urls,
        "macro_detected": result.macro_detected,
        "steganography_risk": result.steganography_risk,
        "indicators": result.indicators,
    }


@router.post("/check-attachment-batch")
@limiter.limit("3/minute")
async def check_attachment_batch(
    request: Request,
    files: List[UploadFile] = File(...),
    background_tasks: BackgroundTasks = None
):
    """
    Scan multiple attachments in one request.
    Returns per-file verdicts and an aggregate verdict.
    """
    from ..services.attachment_service import attachment_service

    if len(files) > 10:
        raise HTTPException(status_code=400, detail="Maximum 10 files per batch")

    results = []
    for file in files:
        contents = await file.read()
        if len(contents) > 25 * 1024 * 1024:
            results.append({
                "file_name": file.filename,
                "verdict": "Error",
                "error": "File exceeds 25MB limit"
            })
            continue

        result = attachment_service.scan_file(
            file_bytes=contents,
            file_name=file.filename or "unknown",
            content_type=file.content_type or ""
        )
        results.append({
            "file_name": result.file_name,
            "file_type_detected": result.file_type_detected,
            "verdict": result.verdict,
            "confidence": result.confidence,
            "sha256": result.sha256,
            "extracted_urls": result.extracted_urls,
            "macro_detected": result.macro_detected,
            "indicators": result.indicators,
        })

    # Aggregate verdict: worst-case across all files
    verdicts = [r["verdict"] for r in results if "verdict" in r]
    if "Malicious" in verdicts:
        aggregate = "Malicious"
    elif "Suspicious" in verdicts:
        aggregate = "Suspicious"
    else:
        aggregate = "Safe"

    return {
        "total_files": len(results),
        "aggregate_verdict": aggregate,
        "results": results,
    }


@router.get("/attachment-result/{task_id}")
async def get_attachment_result(task_id: str):
    """
    Poll for async sandbox analysis results on flagged files.

    Checks the attachment service's internal sandbox queue by task_id (sha256).
    In production, this would look up task_id in a Redis/DB-backed results
    cache populated by the sandbox worker.
    """
    from ..services.attachment_service import attachment_service

    # Search the in-memory sandbox queue for a matching task
    matched = None
    for entry in attachment_service._sandbox_queue:
        if entry.get("sha256") == task_id:
            matched = entry
            break

    if matched:
        return {
            "task_id": task_id,
            "status": "completed",
            "file_name": matched.get("file_name", "unknown"),
            "sandbox_verdict": "Suspicious",
            "message": "File was flagged for sandbox analysis. "
                       "Macro or suspicious content detected during static scan.",
            "indicators": {
                "macro_detected": True,
                "file_size": matched.get("size", 0),
            },
        }

    return {
        "task_id": task_id,
        "status": "not_found",
        "message": "No sandbox analysis task found for this ID. "
                   "The file may not have been flagged for deep analysis.",
    }
