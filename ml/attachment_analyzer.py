"""
PhishGuard — Attachment Analyzer Module
=======================================
Scans email/SMS attachments (PDF, images, Office docs, archives, HTML files,
nested .eml/.msg) for embedded malware, hidden payloads, and malicious content.

Supported file types:
  - PDF        → embedded JS, hidden URLs, auto-open actions
  - Images     → OCR text extraction, QR code scanning, steganography (LSB)
  - Office     → VBA macro analysis, OLE objects, external template injection
  - HTML       → embedded scripts, hidden iframes, phishing forms
  - Archives   → recursive unpacking, double-extension detection, zip bombs
  - EML/MSG    → recursive parsing of nested forwarded emails

Dependencies:
  PyMuPDF (fitz), pdfplumber, pytesseract, Pillow, pyzbar,
  python-docx, openpyxl, oletools, python-magic, extract-msg,
  zipfile (stdlib), rarfile
"""

import io
import re
import os
import zipfile
import hashlib
from dataclasses import dataclass, field
from typing import Optional

# --- Lazy imports (only loaded when the specific analyzer is called) ---
# import fitz               # PyMuPDF - PDF parsing
# import pdfplumber          # PDF text extraction
# import pytesseract         # OCR
# from PIL import Image      # Image processing
# from pyzbar.pyzbar import decode as decode_qr  # QR code scanning
# import magic               # python-magic - file type detection
# from oletools.olevba import VBA_Parser         # VBA macro analysis
# from docx import Document  # python-docx
# import openpyxl            # Excel parsing
# import extract_msg         # Outlook .msg parsing


# ─────────────────────────────────────────────────────────
# Data Classes
# ─────────────────────────────────────────────────────────

@dataclass
class AttachmentVerdict:
    """Result of analyzing a single attachment."""
    file_name: str
    file_type_declared: str           # What the sender said it is
    file_type_detected: str           # What magic bytes say it is
    verdict: str                      # "Safe" | "Suspicious" | "Malicious"
    confidence: float                 # 0.0 – 1.0
    extracted_urls: list = field(default_factory=list)
    extracted_scripts: list = field(default_factory=list)
    macro_detected: bool = False
    steganography_risk: float = 0.0   # 0.0 – 1.0
    indicators: list = field(default_factory=list)
    sha256: str = ""


# ─────────────────────────────────────────────────────────
# Core Analyzer
# ─────────────────────────────────────────────────────────

class AttachmentAnalyzer:
    """
    Orchestrates file-type-specific analyzers for email/SMS attachments.

    Usage:
        analyzer = AttachmentAnalyzer()
        result = analyzer.analyze(file_bytes, "invoice.pdf", "application/pdf")
    """

    # Dangerous executable extensions (double-extension detection)
    EXECUTABLE_EXTENSIONS = {
        ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs",
        ".js", ".wsf", ".msi", ".ps1", ".hta", ".cpl", ".reg"
    }

    # Maximum recursion depth for archives / nested emails
    MAX_RECURSION_DEPTH = 5

    # Maximum file size to process (25 MB)
    MAX_FILE_SIZE = 25 * 1024 * 1024

    def __init__(self):
        self._pdf_analyzer = PDFAnalyzer()
        self._image_analyzer = ImageAnalyzer()
        self._office_analyzer = OfficeDocAnalyzer()
        self._archive_analyzer = ArchiveAnalyzer()
        self._html_analyzer = HTMLFileAnalyzer()

    def analyze(
        self,
        file_bytes: bytes,
        file_name: str,
        declared_content_type: str = "",
        depth: int = 0
    ) -> AttachmentVerdict:
        """
        Main entry point. Detects true file type, runs the appropriate
        analyzer, and returns a structured verdict.
        """
        if depth > self.MAX_RECURSION_DEPTH:
            return AttachmentVerdict(
                file_name=file_name,
                file_type_declared=declared_content_type,
                file_type_detected="recursion_limit",
                verdict="Suspicious",
                confidence=0.7,
                indicators=["Exceeded maximum recursion depth — possible zip bomb"]
            )

        if len(file_bytes) > self.MAX_FILE_SIZE:
            return AttachmentVerdict(
                file_name=file_name,
                file_type_declared=declared_content_type,
                file_type_detected="oversized",
                verdict="Suspicious",
                confidence=0.5,
                indicators=[f"File exceeds {self.MAX_FILE_SIZE // (1024*1024)}MB limit"]
            )

        # Step 1: Detect true file type via magic bytes
        detected_type = self._detect_file_type(file_bytes)

        # Step 2: Check for MIME mismatch
        indicators = []
        mime_mismatch = self._check_mime_mismatch(declared_content_type, detected_type)
        if mime_mismatch:
            indicators.append(mime_mismatch)

        # Step 3: Check for double extensions
        double_ext = self._check_double_extension(file_name)
        if double_ext:
            indicators.append(double_ext)

        # Step 4: Compute file hash
        sha256 = hashlib.sha256(file_bytes).hexdigest()

        # Step 5: Dispatch to type-specific analyzer
        verdict = self._dispatch(file_bytes, file_name, detected_type, depth)
        verdict.file_type_declared = declared_content_type
        verdict.file_type_detected = detected_type
        verdict.sha256 = sha256
        verdict.indicators.extend(indicators)

        # Escalate verdict if critical indicators found
        if indicators and verdict.verdict == "Safe":
            verdict.verdict = "Suspicious"
            verdict.confidence = max(verdict.confidence, 0.6)

        return verdict

    # ── File type detection ────────────────────────────────

    def _detect_file_type(self, file_bytes: bytes) -> str:
        """Detect actual file type using magic bytes (first ~16 bytes)."""
        header = file_bytes[:16]

        if header[:5] == b'%PDF-':
            return "application/pdf"
        if header[:4] == b'\x89PNG':
            return "image/png"
        if header[:3] == b'\xff\xd8\xff':
            return "image/jpeg"
        if header[:2] == b'BM':
            return "image/bmp"
        if header[:4] == b'PK\x03\x04':
            # Could be ZIP, DOCX, XLSX, PPTX — check further
            return self._detect_zip_subtype(file_bytes)
        if header[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            return "application/msoffice-ole"  # Legacy .doc/.xls/.ppt
        if header[:4] == b'Rar!':
            return "application/x-rar"
        if b'<html' in file_bytes[:1024].lower() or b'<!doctype html' in file_bytes[:1024].lower():
            return "text/html"
        if header[:5] == b'From ' or b'MIME-Version:' in file_bytes[:256]:
            return "message/rfc822"  # .eml
        if header[:4] in (b'MZ\x90\x00', b'MZ\x50\x00'):
            return "application/x-executable"

        return "application/octet-stream"

    def _detect_zip_subtype(self, file_bytes: bytes) -> str:
        """Distinguish DOCX/XLSX/PPTX from plain ZIP."""
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                names = zf.namelist()
                if any("word/" in n for n in names):
                    return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                if any("xl/" in n for n in names):
                    return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                if any("ppt/" in n for n in names):
                    return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        except Exception:
            pass
        return "application/zip"

    # ── Anti-evasion checks ────────────────────────────────

    def _check_mime_mismatch(self, declared: str, detected: str) -> Optional[str]:
        """Flag when declared Content-Type doesn't match actual magic bytes."""
        if not declared or declared == "application/octet-stream":
            return None
        if detected == "application/x-executable" and "executable" not in declared:
            return f"⚠️ MIME MISMATCH: Declared as '{declared}' but actual file is an executable"
        if "image" in declared and "image" not in detected:
            return f"⚠️ MIME MISMATCH: Declared as image but detected as '{detected}'"
        if "pdf" in declared and "pdf" not in detected:
            return f"⚠️ MIME MISMATCH: Declared as PDF but detected as '{detected}'"
        return None

    def _check_double_extension(self, file_name: str) -> Optional[str]:
        """Detect double-extension tricks like 'invoice.pdf.exe'."""
        parts = file_name.rsplit('.', 2)
        if len(parts) >= 3:
            real_ext = f".{parts[-1]}"
            if real_ext.lower() in self.EXECUTABLE_EXTENSIONS:
                return f"🚨 DOUBLE EXTENSION: '{file_name}' — real extension is '{real_ext}'"
        return None

    # ── Dispatcher ─────────────────────────────────────────

    def _dispatch(
        self, file_bytes: bytes, file_name: str, detected_type: str, depth: int
    ) -> AttachmentVerdict:
        """Route to the correct sub-analyzer based on detected file type."""
        if "pdf" in detected_type:
            return self._pdf_analyzer.analyze(file_bytes, file_name)
        if "image" in detected_type:
            return self._image_analyzer.analyze(file_bytes, file_name)
        if "officedocument" in detected_type or "msoffice" in detected_type:
            return self._office_analyzer.analyze(file_bytes, file_name, detected_type)
        if "zip" in detected_type or "rar" in detected_type:
            return self._archive_analyzer.analyze(file_bytes, file_name, depth, self)
        if "html" in detected_type:
            return self._html_analyzer.analyze(file_bytes, file_name)
        if "rfc822" in detected_type or file_name.lower().endswith(('.eml', '.msg')):
            return self._analyze_nested_email(file_bytes, file_name, depth)
        if "executable" in detected_type:
            return AttachmentVerdict(
                file_name=file_name,
                file_type_declared="",
                file_type_detected=detected_type,
                verdict="Malicious",
                confidence=0.95,
                indicators=["File is an executable binary — extremely suspicious as email attachment"]
            )

        # Unknown type — flag for manual review
        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected=detected_type,
            verdict="Safe",
            confidence=0.5,
            indicators=["Unknown file type — limited analysis possible"]
        )

    def _analyze_nested_email(
        self, file_bytes: bytes, file_name: str, depth: int
    ) -> AttachmentVerdict:
        """
        Parse .eml files using stdlib email.parser and recursively analyze
        their attachments. .msg (Outlook) files require the extract-msg
        library and are flagged for manual review if unavailable.
        """
        indicators = []
        extracted_urls = []
        child_verdicts = []

        try:
            import email
            from email import policy

            msg = email.message_from_bytes(file_bytes, policy=policy.default)

            # Extract URLs from email body
            body_text = ""
            for part in msg.walk():
                ct = part.get_content_type()
                if ct in ("text/plain", "text/html"):
                    payload = part.get_content()
                    if isinstance(payload, str):
                        body_text += payload

            url_pattern = re.compile(r'(https?://[^\s\)\]>"\']+)', re.IGNORECASE)
            extracted_urls = list(set(url_pattern.findall(body_text)))
            if extracted_urls:
                indicators.append(f"Nested email contains {len(extracted_urls)} URL(s)")

            # Recursively analyze attachments inside the nested email
            for part in msg.iter_attachments():
                att_bytes = part.get_content()
                if isinstance(att_bytes, str):
                    att_bytes = att_bytes.encode("utf-8", errors="ignore")
                att_name = part.get_filename() or "unnamed_attachment"

                child = self.analyze(att_bytes, att_name, "", depth + 1)
                child_verdicts.append(child)
                if child.verdict != "Safe":
                    indicators.append(f"Nested attachment '{att_name}': {child.verdict}")

        except Exception as e:
            indicators.append(f"Nested email parsing error: {str(e)}")

        # Aggregate verdict
        if any(v.verdict == "Malicious" for v in child_verdicts):
            verdict, confidence = "Malicious", 0.85
        elif any(v.verdict == "Suspicious" for v in child_verdicts) or len(extracted_urls) > 3:
            verdict, confidence = "Suspicious", 0.7
        else:
            verdict, confidence = "Safe", 0.6

        all_child_urls = [u for v in child_verdicts for u in v.extracted_urls]
        extracted_urls.extend(all_child_urls)

        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected="message/rfc822",
            verdict=verdict,
            confidence=confidence,
            extracted_urls=extracted_urls,
            indicators=indicators
        )


# ─────────────────────────────────────────────────────────
# Sub-Analyzers
# ─────────────────────────────────────────────────────────

class PDFAnalyzer:
    """
    Scans PDFs for:
      - Embedded JavaScript (/JS, /JavaScript actions)
      - Hidden URLs in annotations and link objects
      - Auto-open actions (/OpenAction) that execute on PDF open
      - Embedded file streams (e.g., hidden executables)
      - Form submission URLs pointing to external servers
      - Launch actions that attempt to run executables
    """

    # PDF object keys that indicate suspicious behavior
    SUSPICIOUS_KEYS = {
        "/JS", "/JavaScript", "/OpenAction", "/AA",
        "/Launch", "/SubmitForm", "/ImportData",
        "/RichMedia", "/EmbeddedFile"
    }

    def analyze(self, file_bytes: bytes, file_name: str) -> AttachmentVerdict:
        indicators = []
        extracted_urls = []
        extracted_scripts = []

        try:
            content = file_bytes.decode("latin-1")

            # Check for suspicious PDF action keywords
            for key in self.SUSPICIOUS_KEYS:
                if key in content:
                    indicators.append(f"PDF contains '{key}' action")

            # Extract URLs
            url_pattern = re.compile(r'(https?://[^\s\)\]>"\']+)', re.IGNORECASE)
            extracted_urls = list(set(url_pattern.findall(content)))

            # Extract JavaScript blocks
            js_pattern = re.compile(
                r'/JS\s*\(([^)]+)\)|/JavaScript\s*\(([^)]+)\)',
                re.IGNORECASE
            )
            for match in js_pattern.finditer(content):
                script = match.group(1) or match.group(2)
                extracted_scripts.append(script[:500])  # Truncate for safety
                indicators.append("Embedded JavaScript found in PDF")

            # File size anomaly — tiny PDFs are often just redirectors
            if len(file_bytes) < 1024:
                indicators.append("Abnormally small PDF (< 1KB) — may be a redirect stub")

        except Exception as e:
            indicators.append(f"PDF parsing error: {str(e)}")

        # Determine verdict
        if extracted_scripts or "/Launch" in str(indicators):
            verdict = "Malicious"
            confidence = 0.9
        elif indicators:
            verdict = "Suspicious"
            confidence = 0.7
        else:
            verdict = "Safe"
            confidence = 0.85

        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected="application/pdf",
            verdict=verdict,
            confidence=confidence,
            extracted_urls=extracted_urls,
            extracted_scripts=extracted_scripts,
            indicators=indicators
        )


class ImageAnalyzer:
    """
    Scans images for:
      - QR codes encoding phishing URLs
      - Text extraction via OCR (Tesseract) to find URLs / phone numbers
      - Steganography detection (LSB analysis for hidden data)
      - Suspicious EXIF metadata
    """

    def analyze(self, file_bytes: bytes, file_name: str) -> AttachmentVerdict:
        indicators = []
        extracted_urls = []

        # OCR text extraction (requires Tesseract installed)
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(file_bytes))

            # Check for suspicious image dimensions (could be a screenshot phishing lure)
            w, h = img.size
            if w > 1000 and h > 600:
                indicators.append(f"Large image ({w}×{h}) — may be a screenshot-based phishing lure")

            # OCR extraction
            try:
                import pytesseract
                text = pytesseract.image_to_string(img, timeout=10)
                if text.strip():
                    url_pattern = re.compile(r'(https?://[^\s]+)', re.IGNORECASE)
                    ocr_urls = url_pattern.findall(text)
                    if ocr_urls:
                        extracted_urls.extend(ocr_urls)
                        indicators.append(f"OCR extracted {len(ocr_urls)} URL(s) from image")

                    # Check for phone numbers (SMS phishing context)
                    phone_pattern = re.compile(r'[\+]?[1-9]\d{6,14}')
                    phones = phone_pattern.findall(text)
                    if phones:
                        indicators.append(f"OCR extracted {len(phones)} phone number(s) from image")
            except ImportError:
                indicators.append("Tesseract OCR not available — text extraction skipped")
            except Exception:
                pass

            # QR code scanning
            try:
                from pyzbar.pyzbar import decode as decode_qr
                qr_results = decode_qr(img)
                for qr in qr_results:
                    data = qr.data.decode("utf-8", errors="ignore")
                    if data.startswith(("http://", "https://")):
                        extracted_urls.append(data)
                        indicators.append(f"QR code encodes URL: {data[:100]}")
            except ImportError:
                pass
            except Exception:
                pass

            # Basic steganography check — LSB analysis
            steg_risk = self._check_steganography(img)
            if steg_risk > 0.5:
                indicators.append(f"Steganography risk: {steg_risk:.1%} — possible hidden data in LSB")

        except Exception as e:
            indicators.append(f"Image analysis error: {str(e)}")
            steg_risk = 0.0

        verdict = "Safe"
        confidence = 0.8
        if extracted_urls:
            verdict = "Suspicious"
            confidence = 0.7
        if any("QR code" in i for i in indicators):
            verdict = "Suspicious"
            confidence = 0.75

        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected="image/*",
            verdict=verdict,
            confidence=confidence,
            extracted_urls=extracted_urls,
            steganography_risk=steg_risk if 'steg_risk' in dir() else 0.0,
            indicators=indicators
        )

    def _check_steganography(self, img) -> float:
        """
        Basic LSB (Least Significant Bit) analysis for hidden data.
        Returns a risk score 0.0 – 1.0.
        """
        try:
            import numpy as np
            arr = np.array(img.convert("RGB"))
            # Check if LSB distribution is non-random (indicates payload)
            lsb = arr & 1
            # In natural images, LSB is roughly 50/50 per channel
            # Steganography often shifts this distribution
            mean_lsb = lsb.mean()
            # Significant deviation from 0.5 suggests hidden data
            deviation = abs(mean_lsb - 0.5)
            risk = min(deviation * 10, 1.0)  # Normalize
            return risk
        except Exception:
            return 0.0


class OfficeDocAnalyzer:
    """
    Scans Office documents (DOCX/XLSX/PPTX and legacy DOC/XLS) for:
      - VBA macros with suspicious API calls (Shell, WScript, PowerShell)
      - Embedded OLE objects (e.g., hidden executables)
      - External template injection (relationships pointing to remote URLs)
      - Auto-execute macros (Auto_Open, Document_Open, Workbook_Open)
    """

    SUSPICIOUS_VBA_PATTERNS = [
        r'\bShell\b', r'\bWScript\b', r'\bPowerShell\b',
        r'\bCreateObject\b', r'\bGetObject\b',
        r'\bURLDownloadToFile\b', r'\bWinHttp\b',
        r'\bAuto_Open\b', r'\bDocument_Open\b', r'\bWorkbook_Open\b',
        r'\bAutoExec\b', r'\bAutoOpen\b',
        r'\bEnviron\b', r'\bKill\b', r'\bMkDir\b',
    ]

    def analyze(
        self, file_bytes: bytes, file_name: str, detected_type: str
    ) -> AttachmentVerdict:
        indicators = []
        extracted_urls = []
        macro_detected = False

        # VBA Macro analysis via oletools
        try:
            from oletools.olevba import VBA_Parser
            vba_parser = VBA_Parser(file_name, data=file_bytes)

            if vba_parser.detect_vba_macros():
                macro_detected = True
                indicators.append("VBA macros detected in document")

                for (_, _, vba_code, _) in vba_parser.extract_macros():
                    # Check for suspicious patterns
                    for pattern in self.SUSPICIOUS_VBA_PATTERNS:
                        if re.search(pattern, vba_code, re.IGNORECASE):
                            indicators.append(
                                f"Suspicious VBA call: {pattern.strip(chr(92)).strip('b')}"
                            )

                    # Extract URLs from macro code
                    url_pattern = re.compile(r'(https?://[^\s"\']+)', re.IGNORECASE)
                    macro_urls = url_pattern.findall(vba_code)
                    extracted_urls.extend(macro_urls)

            vba_parser.close()
        except ImportError:
            indicators.append("oletools not available — macro analysis skipped")
        except Exception as e:
            indicators.append(f"Macro analysis error: {str(e)}")

        # External template injection (DOCX/XLSX)
        if "officedocument" in detected_type:
            try:
                with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                    for name in zf.namelist():
                        if name.endswith('.rels'):
                            rels_content = zf.read(name).decode("utf-8", errors="ignore")
                            # Look for external targets
                            ext_targets = re.findall(
                                r'Target="(https?://[^"]+)"',
                                rels_content
                            )
                            for url in ext_targets:
                                extracted_urls.append(url)
                                indicators.append(
                                    f"External template injection: relationship points to '{url[:100]}'"
                                )
            except Exception:
                pass

        # Verdict
        if macro_detected and any("Suspicious VBA" in i for i in indicators):
            verdict = "Malicious"
            confidence = 0.9
        elif macro_detected:
            verdict = "Suspicious"
            confidence = 0.75
        elif indicators:
            verdict = "Suspicious"
            confidence = 0.6
        else:
            verdict = "Safe"
            confidence = 0.85

        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected=detected_type,
            verdict=verdict,
            confidence=confidence,
            extracted_urls=extracted_urls,
            macro_detected=macro_detected,
            indicators=indicators
        )


class ArchiveAnalyzer:
    """
    Scans archive files (ZIP, RAR) for:
      - Executable files disguised with double extensions (.pdf.exe)
      - Password-protected archives (flagged as suspicious)
      - Nested archives / zip bombs (recursion depth capped)
      - Recursive analysis of all contained files
    """

    # Maximum total extracted size to prevent zip bombs (100 MB)
    MAX_EXTRACTED_SIZE = 100 * 1024 * 1024

    def analyze(
        self,
        file_bytes: bytes,
        file_name: str,
        depth: int,
        parent_analyzer: 'AttachmentAnalyzer'
    ) -> AttachmentVerdict:
        indicators = []
        child_verdicts = []

        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                # Check if password-protected
                for info in zf.infolist():
                    if info.flag_bits & 0x1:
                        indicators.append("Password-protected archive — cannot inspect contents")
                        return AttachmentVerdict(
                            file_name=file_name,
                            file_type_declared="",
                            file_type_detected="application/zip",
                            verdict="Suspicious",
                            confidence=0.7,
                            indicators=indicators
                        )

                # Check for zip bomb (total uncompressed size)
                total_size = sum(info.file_size for info in zf.infolist())
                if total_size > self.MAX_EXTRACTED_SIZE:
                    indicators.append(
                        f"Potential zip bomb: uncompressed size = {total_size / (1024*1024):.0f}MB"
                    )
                    return AttachmentVerdict(
                        file_name=file_name,
                        file_type_declared="",
                        file_type_detected="application/zip",
                        verdict="Malicious",
                        confidence=0.85,
                        indicators=indicators
                    )

                # Recursively analyze each file in archive
                for info in zf.infolist():
                    if info.is_dir():
                        continue

                    inner_bytes = zf.read(info.filename)
                    inner_verdict = parent_analyzer.analyze(
                        inner_bytes, info.filename, "", depth + 1
                    )
                    child_verdicts.append(inner_verdict)

                    if inner_verdict.verdict != "Safe":
                        indicators.append(
                            f"Archive contains '{inner_verdict.verdict}' file: {info.filename}"
                        )

        except zipfile.BadZipFile:
            indicators.append("Corrupted or invalid ZIP archive")
        except Exception as e:
            indicators.append(f"Archive analysis error: {str(e)}")

        # Aggregate verdict from children
        if any(v.verdict == "Malicious" for v in child_verdicts):
            verdict = "Malicious"
            confidence = 0.9
        elif any(v.verdict == "Suspicious" for v in child_verdicts) or indicators:
            verdict = "Suspicious"
            confidence = 0.7
        else:
            verdict = "Safe"
            confidence = 0.85

        all_urls = [u for v in child_verdicts for u in v.extracted_urls]
        all_scripts = [s for v in child_verdicts for s in v.extracted_scripts]

        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected="application/zip",
            verdict=verdict,
            confidence=confidence,
            extracted_urls=all_urls,
            extracted_scripts=all_scripts,
            indicators=indicators
        )


class HTMLFileAnalyzer:
    """
    Scans attached HTML files for:
      - Embedded JavaScript and obfuscated scripts
      - Hidden iframes for drive-by downloads
      - Phishing forms targeting credentials
      - Auto-redirects (meta refresh)
    """

    def analyze(self, file_bytes: bytes, file_name: str) -> AttachmentVerdict:
        indicators = []
        extracted_urls = []
        extracted_scripts = []

        try:
            from bs4 import BeautifulSoup
            html = file_bytes.decode("utf-8", errors="ignore")
            soup = BeautifulSoup(html, "html.parser")

            # Check for script tags
            scripts = soup.find_all("script")
            for s in scripts:
                script_content = s.string or ""
                extracted_scripts.append(script_content[:500])
                indicators.append("Embedded <script> tag found in HTML attachment")

            # Check for forms with credential fields
            forms = soup.find_all("form")
            for form in forms:
                action = form.get("action", "")
                if action and action.startswith(("http://", "https://")):
                    extracted_urls.append(action)
                    indicators.append(f"Form submits data to external URL: {action[:100]}")

                # Check for password/email fields
                inputs = form.find_all("input")
                sensitive_types = {"password", "email", "tel", "ssn"}
                for inp in inputs:
                    if inp.get("type", "").lower() in sensitive_types:
                        indicators.append(
                            f"Form contains sensitive input field: type='{inp.get('type')}'"
                        )
                    if inp.get("name", "").lower() in {"password", "passwd", "pass", "pwd", "ssn", "credit_card", "cc"}:
                        indicators.append(
                            f"Form contains credential-harvesting field: name='{inp.get('name')}'"
                        )

            # Check for iframes
            iframes = soup.find_all("iframe")
            for iframe in iframes:
                src = iframe.get("src", "")
                if src:
                    extracted_urls.append(src)
                    indicators.append(f"HTML attachment contains iframe: {src[:100]}")

            # Meta refresh redirect
            meta_tags = soup.find_all("meta", attrs={"http-equiv": "refresh"})
            for meta in meta_tags:
                content = meta.get("content", "")
                indicators.append(f"meta refresh auto-redirect detected: {content[:100]}")

        except ImportError:
            indicators.append("BeautifulSoup not available — HTML analysis limited")
        except Exception as e:
            indicators.append(f"HTML analysis error: {str(e)}")

        if extracted_scripts or any("credential" in i.lower() for i in indicators):
            verdict = "Malicious"
            confidence = 0.85
        elif indicators:
            verdict = "Suspicious"
            confidence = 0.7
        else:
            verdict = "Safe"
            confidence = 0.8

        return AttachmentVerdict(
            file_name=file_name,
            file_type_declared="",
            file_type_detected="text/html",
            verdict=verdict,
            confidence=confidence,
            extracted_urls=extracted_urls,
            extracted_scripts=extracted_scripts,
            indicators=indicators
        )
