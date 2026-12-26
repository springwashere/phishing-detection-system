"""
PhishGuard — Email Check Router
Endpoints for email text analysis AND full email scan (hidden content + attachments).
All extracted URLs are automatically scanned through the URL classifier without user interaction.
"""

import re
import logging
import asyncio
from fastapi import APIRouter, UploadFile, File, Form, Request
from pydantic import BaseModel
from typing import Optional, List

from ..rate_limit import limiter

logger = logging.getLogger(__name__)
router = APIRouter()

# Regex for extracting URLs from plain text or HTML bodies
_URL_RE = re.compile(r'https?://[^\s<>"\')]+', re.IGNORECASE)


def _extract_urls_from_text(text: str) -> List[str]:
    """Extract and deduplicate URLs from a string, stripping trailing punctuation."""
    if not text:
        return []
    raw = _URL_RE.findall(text)
    # Strip trailing punctuation that isn't part of the URL
    cleaned = [re.sub(r'[.,;!"\')]+$', '', u) for u in raw]
    # Deduplicate while preserving order
    seen = set()
    unique = []
    for u in cleaned:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    return unique


async def _scan_urls(urls: List[str], max_urls: int = 20) -> List[dict]:
    """
    Scan a list of URLs through the full URL classification pipeline.
    Returns a list of per-URL verdict dicts. Caps at max_urls to avoid
    excessive latency on emails with many links.
    """
    from ..services.ml_service import ml_service

    if not urls:
        return []

    urls_to_scan = urls[:max_urls]
    tasks = [ml_service.get_url_verdict(url) for url in urls_to_scan]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    url_flags = []
    for url, res in zip(urls_to_scan, results):
        if isinstance(res, Exception):
            logger.warning("URL scan failed for %s: %s", url, res)
            url_flags.append({
                "url": url,
                "verdict": "Error",
                "tier": "ERROR",
                "confidence": 0.0,
                "phishing_probability": 0.0,
                "error": str(res),
            })
        else:
            url_flags.append({
                "url": res.get("url", url),
                "verdict": res.get("verdict", "Unknown"),
                "tier": res.get("tier", "UNKNOWN"),
                "confidence": res.get("confidence", 0.0),
                "phishing_probability": res.get("phishing_probability", 0.0),
                "models_used": res.get("models_used", []),
            })
    return url_flags


def _determine_intention(verdict: str, tactics: List[str], url_flags: List[dict]) -> str:
    if verdict == "Safe" and not any(u.get("tier") in ("BLOCK", "WARNING") for u in url_flags):
        return "Safe"
    
    tactics_set = set(tactics)
    if "extortion" in tactics_set:
        return "Extortion"
    if "malware_delivery" in tactics_set:
        return "Malware"
    if "fear" in tactics_set or "urgency" in tactics_set or "fomo" in tactics_set:
        return "Pressure"
    if "reward" in tactics_set or "sympathy" in tactics_set:
        return "Fraud"
    if "authority" in tactics_set or "trust" in tactics_set or "tech_support" in tactics_set:
        return "Impersonation"
        
    return "Scam"


class EmailCheckRequest(BaseModel):
    sender: Optional[str] = ""
    subject: Optional[str] = ""
    body: Optional[str] = ""
    urls: Optional[List[str]] = []


@router.post("/check-email")
@limiter.limit("20/minute")
async def check_email(request: Request):
    """
    Email analysis: DistilBERT phishing classifier + adversarial NLP + automatic
    URL scanning of every link found in the email body.
    Accepts both JSON body and form data.
    
    All URLs embedded in the email are automatically extracted and scanned
    through the full URL classification pipeline (XGBoost+RF, WHOIS, ThreatIntel)
    without requiring user interaction.
    
    Returns:
      - Email NLP verdict (Safe/Phishing/Suspicious)
      - url_flags: per-URL verdicts for every link in the email
      - Combined verdict that escalates if any URL is malicious
    
    Latency: ~100-500ms depending on number of URLs
    """
    from ..services.ml_service import ml_service
    import json as json_mod

    try:
        # Support both JSON and Form data (Gmail add-on sends JSON, browser sends Form)
        content_type = request.headers.get("content-type", "")
        sender = ""
        subject = ""
        body = ""
        client_urls = []

        if "application/json" in content_type:
            # Read raw body and sanitize invalid JSON escape sequences
            # (phishing email bodies often contain backslashes that break json.loads)
            raw_bytes = await request.body()
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            # Fix invalid \escape sequences: escape any \ not followed by valid JSON escape chars
            raw_text = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', raw_text)
            try:
                data = json_mod.loads(raw_text)
            except Exception:
                data = {}
            sender = data.get("sender", "") or ""
            subject = data.get("subject", "") or ""
            body = data.get("body", "") or ""
            client_urls = data.get("urls", []) or []
        else:
            form = await request.form()
            sender = form.get("sender", "") or ""
            subject = form.get("subject", "") or ""
            body = form.get("body", "") or ""

        # 1. Run NLP verdict on email text
        verdict = await ml_service.get_email_verdict(sender, subject, body)

        # 2. Collect URLs: use client-provided URLs + extract any additional from body
        all_urls = list(client_urls) if client_urls else []
        body_urls = _extract_urls_from_text(body)
        # Merge without duplicates
        seen = set(all_urls)
        for u in body_urls:
            if u not in seen:
                all_urls.append(u)
                seen.add(u)

        # 3. Scan every URL through the URL classifier
        url_flags = await _scan_urls(all_urls)

        # 4. Escalate verdict if any URL is dangerous
        email_verdict = verdict["verdict"]
        email_tier = verdict["tier"]
        email_confidence = verdict["confidence"]

        phishing_urls = [u for u in url_flags if u["tier"] in ("BLOCK", "WARNING")]
        if phishing_urls:
            worst_prob = max(u["phishing_probability"] for u in phishing_urls)
            if worst_prob >= 0.90:
                email_verdict = "Phishing"
                email_tier = "BLOCK"
                email_confidence = max(email_confidence, worst_prob)
            elif worst_prob >= 0.50 and email_tier != "BLOCK":
                email_verdict = "Likely Phishing"
                email_tier = "WARNING"
                email_confidence = max(email_confidence, worst_prob)
            else:
                email_confidence = max(email_confidence, worst_prob)

        # 5. Determine intention and explanation
        intention = _determine_intention(email_verdict, verdict.get("tactics", []), url_flags)
        
        explanation = "Legitimate email."
        if email_tier != "SAFE":
            if intention == "Extortion":
                explanation = "Threatens to release private info or cause harm."
            elif intention == "Malware":
                explanation = "Attempts to deliver a malicious file or link."
            elif intention == "Pressure":
                explanation = "Uses urgency or fear to force quick action."
            elif intention == "Fraud":
                explanation = "Promises fake rewards or asks for advance fees."
            elif intention == "Impersonation":
                explanation = "Impersonates a trusted entity or authority."
            else:
                explanation = "Contains suspicious language or malicious links."

        return {
            "verdict": email_verdict,
            "tier": email_tier,
            "confidence": email_confidence,
            "adversarial_flag": len(verdict.get("tactics", [])) > 0,
            "tactics": verdict.get("tactics", []),
            "top_features": verdict.get("top_features", {}),
            "url_flags": url_flags,
            "urls_scanned": len(url_flags),
            "intention": intention,
            "explanation": explanation,
        }
    except Exception as e:
        logger.error("Email check failed: %s", e, exc_info=True)
        return {
            "verdict": "Error",
            "tier": "ERROR",
            "confidence": 0.0,
            "adversarial_flag": False,
            "tactics": [],
            "top_features": {},
            "url_flags": [],
            "urls_scanned": 0,
            "error": str(e),
        }


@router.post("/check-email-full")
@limiter.limit("5/minute")
async def check_email_full(
    request: Request,
    sender: str = Form(""),
    subject: str = Form(""),
    body_html: str = Form(""),
    attachments: Optional[List[UploadFile]] = File(None)
):
    """
    Full email scan: text analysis + hidden content detection + attachment scanning.
    
    Orchestrates:
      1. Hidden Content Detector on raw HTML body
      2. Attachment Analyzer on each attached file
      3. URL Classifier on all extracted URLs
      4. Returns combined verdict with per-component breakdown
    
    Latency: ~500ms-5s depending on attachments
    """
    from ..services.attachment_service import attachment_service
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
    from ml.hidden_content_detector import HiddenContentDetector

    results = {
        "email_text_verdict": None,
        "hidden_content": None,
        "attachment_verdicts": [],
        "all_extracted_urls": [],
        "combined_verdict": "Safe",
        "combined_confidence": 1.0,
    }

    from ..services.ml_service import ml_service
    # 1. Text analysis (Email NLP + Adversarial)
    results["email_text_verdict"] = await ml_service.get_email_verdict(sender, subject, body_html)

    # 2. Hidden content scan
    if body_html:
        detector = HiddenContentDetector()
        hidden_report = detector.scan(body_html)
        results["hidden_content"] = {
            "risk_summary": hidden_report.risk_summary,
            "total_threats": hidden_report.total_threats_found,
            "hidden_links": [
                {"type": t.threat_type, "risk": t.risk_level,
                 "description": t.description, "url": t.extracted_url}
                for t in hidden_report.hidden_links
            ],
            "hidden_scripts": [
                {"type": t.threat_type, "risk": t.risk_level,
                 "description": t.description}
                for t in hidden_report.hidden_scripts
            ],
            "tracking_pixels": [
                {"type": t.threat_type, "url": t.extracted_url}
                for t in hidden_report.tracking_pixels
            ],
        }
        results["all_extracted_urls"].extend(hidden_report.all_extracted_urls)

    # 3. Attachment scanning
    if attachments:
        for file in attachments:
            contents = await file.read()
            if len(contents) > 25 * 1024 * 1024:
                results["attachment_verdicts"].append({
                    "file_name": file.filename,
                    "verdict": "Error",
                    "error": "Exceeds 25MB limit"
                })
                continue

            att_result = attachment_service.scan_file(
                file_bytes=contents,
                file_name=file.filename or "unknown",
                content_type=file.content_type or ""
            )
            results["attachment_verdicts"].append({
                "file_name": att_result.file_name,
                "file_type_detected": att_result.file_type_detected,
                "verdict": att_result.verdict,
                "confidence": att_result.confidence,
                "indicators": att_result.indicators,
                "extracted_urls": att_result.extracted_urls,
                "macro_detected": att_result.macro_detected,
            })
            results["all_extracted_urls"].extend(att_result.extracted_urls)

    # 4. Scan all extracted URLs through the URL classifier
    url_verdicts = await _scan_urls(results["all_extracted_urls"])
    results["url_verdicts"] = url_verdicts
    results["urls_scanned"] = len(url_verdicts)

    # 5. Determine combined verdict (worst-case escalation)
    all_verdicts = []
    
    # Push NLP verdict onto the stack
    nlp_v = results.get("email_text_verdict", {}).get("verdict")
    if nlp_v:
        all_verdicts.append(nlp_v)
        
    if results.get("hidden_content"):
        risk = results["hidden_content"]["risk_summary"]
        if risk in ("High", "Critical"):
            all_verdicts.append("Malicious")
        elif risk == "Medium":
            all_verdicts.append("Suspicious")

    for av in results["attachment_verdicts"]:
        if "verdict" in av:
            all_verdicts.append(av["verdict"])

    # Escalate based on URL verdicts
    for uv in url_verdicts:
        if uv.get("tier") == "BLOCK":
            all_verdicts.append("Malicious")
        elif uv.get("tier") == "WARNING":
            all_verdicts.append("Suspicious")

    if "Malicious" in all_verdicts:
        results["combined_verdict"] = "Malicious"
        results["combined_confidence"] = 0.9
    elif "Suspicious" in all_verdicts:
        results["combined_verdict"] = "Suspicious"
        results["combined_confidence"] = 0.7
    else:
        results["combined_verdict"] = "Safe"
        results["combined_confidence"] = 0.85

    return results


class EmailExplainRequest(BaseModel):
    sender: Optional[str] = ""
    subject: Optional[str] = ""
    body: Optional[str] = ""

@router.post("/explain-email")
@limiter.limit("20/minute")
async def explain_email(request: Request, body: EmailExplainRequest):
    """
    Generate a simple, human-readable explanation for an email verdict.
    """
    from ..services.ml_service import ml_service
    try:
        verdict = await ml_service.get_email_verdict(body.sender, body.subject, body.body)
        explanation = []
        tier = verdict.get("tier", "SAFE")
        tactics = verdict.get("tactics", [])
        
        if tier == "SAFE":
            explanation.append("The sender is recognized as a legitimate and safe domain.")
            explanation.append("The email text does not contain typical phishing language or manipulative tactics.")
        else:
            explanation.append("The email language contains patterns strongly associated with phishing or scams.")
            if tactics:
                tactics_str = ", ".join(tactics)
                explanation.append(f"Manipulative tactics detected: {tactics_str}.")
                
                # Determine phishing type based on tactics
                if "extortion" in tactics:
                    explanation.append("Phishing Type: Extortion/Sextortion Scam (threatens to release private info unless paid).")
                elif "malware_delivery" in tactics:
                    explanation.append("Phishing Type: Malware Delivery (attempts to trick you into downloading a malicious file).")
                elif "fear" in tactics or "urgency" in tactics or "fomo" in tactics:
                    explanation.append("Phishing Type: Pressure/Urgency Phishing (often used in fake invoices, limited-time offers, or account suspensions).")
                elif "reward" in tactics or "sympathy" in tactics:
                    explanation.append("Phishing Type: Advance-Fee/Reward or Charity Scam (promises money/prizes or asks for donations).")
                elif "authority" in tactics:
                    explanation.append("Phishing Type: Business Email Compromise (BEC) / CEO Fraud (impersonates executives or IT).")
                elif "trust" in tactics:
                    explanation.append("Phishing Type: Spear Phishing (uses familiar language to build false trust).")
                elif "tech_support" in tactics:
                    explanation.append("Phishing Type: Tech Support / Invoice Scam (claims you were charged for a service or have a virus).")
                elif "curiosity" in tactics:
                    explanation.append("Phishing Type: Clickbait Scam (uses curiosity to trick you into clicking a malicious link).")
            
            top_feats = verdict.get("top_features", {})
            adv_score = top_feats.get("Adversarial_Threat_Score", 0.0)
            if adv_score > 0.5:
                explanation.append("The email appears to be using adversarial language to create a false sense of urgency or fear.")
                
        return {
            "explanation": explanation,
            "tactics": tactics
        }
    except Exception as e:
        logger.error(f"Explain email failed: {e}")
        return {"explanation": ["Analysis failed. Unable to generate explanation."], "tactics": []}
