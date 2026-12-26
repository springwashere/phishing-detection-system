"""
PhishGuard — Attachment Service
Orchestrates file parsing, analysis, and sandbox forwarding.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from ml.attachment_analyzer import AttachmentAnalyzer, AttachmentVerdict


class AttachmentService:
    """
    Backend service that wraps the ML AttachmentAnalyzer module
    and coordinates with Sandbox and Threat Intel services.
    """

    def __init__(self):
        self.analyzer = AttachmentAnalyzer()
        self._sandbox_queue = []  # Files queued for deep analysis

    def scan_file(
        self,
        file_bytes: bytes,
        file_name: str,
        content_type: str = ""
    ) -> AttachmentVerdict:
        """
        Analyze a single file attachment.
        
        1. Run AttachmentAnalyzer (type detection + content scan)
        2. If URLs extracted, pipe them through URL classifier
        3. If suspicious, queue for sandbox analysis
        """
        result = self.analyzer.analyze(
            file_bytes=file_bytes,
            file_name=file_name,
            declared_content_type=content_type
        )

        # If URLs were extracted, we'd run them through the URL classifier
        if result.extracted_urls:
            # URL scanning is handled at the router level (check-email-full)
            # to avoid circular imports with ml_service. The router iterates
            # extracted URLs through ml_service.get_url_verdict() after this
            # service returns.
            pass

        # Auto-queue suspicious files for sandbox
        if result.verdict in ("Suspicious", "Malicious") and result.macro_detected:
            self._queue_for_sandbox(file_bytes, file_name, result.sha256)

        return result

    def _queue_for_sandbox(self, file_bytes: bytes, file_name: str, sha256: str):
        """Queue a file for deeper sandbox behavioral analysis."""
        self._sandbox_queue.append({
            "file_name": file_name,
            "sha256": sha256,
            "size": len(file_bytes),
        })
        # Sandbox integration: In production, this would call
        # sandbox_service.analyze_file() for behavioral analysis in an
        # isolated environment. Currently logs to internal queue for
        # future implementation.


attachment_service = AttachmentService()
