"""
PhishGuard — Hidden Content Detector Module
Scans raw email HTML/MIME for stealth phishing techniques.
Dependencies: beautifulsoup4, lxml
Latency: ~50-150ms (pure parsing)
"""

import re
import base64
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class HiddenThreat:
    threat_type: str
    risk_level: str
    description: str
    evidence: str = ""
    extracted_url: str = ""


@dataclass
class HiddenContentReport:
    hidden_links: list = field(default_factory=list)
    hidden_scripts: list = field(default_factory=list)
    tracking_pixels: list = field(default_factory=list)
    other_threats: list = field(default_factory=list)
    risk_summary: str = "Clean"
    total_threats_found: int = 0
    all_extracted_urls: list = field(default_factory=list)


class HiddenContentDetector:
    ZERO_WIDTH_CHARS = {
        '\u200b': 'ZERO WIDTH SPACE', '\u200c': 'ZERO WIDTH NON-JOINER',
        '\u200d': 'ZERO WIDTH JOINER', '\ufeff': 'BOM',
        '\u200e': 'LTR MARK', '\u200f': 'RTL MARK',
    }

    HIDING_CSS = [
        (r'display\s*:\s*none', 'display:none'),
        (r'visibility\s*:\s*hidden', 'visibility:hidden'),
        (r'font-size\s*:\s*0', 'font-size:0'),
        (r'opacity\s*:\s*0(?:\.0+)?(?:\s|;|$)', 'opacity:0'),
        (r'position\s*:\s*absolute\s*;\s*left\s*:\s*-\d+', 'offscreen'),
    ]

    JS_OBFUSCATION = [
        (r'\beval\s*\(', 'eval()'), (r'\batob\s*\(', 'atob()'),
        (r'String\.fromCharCode', 'fromCharCode'), (r'document\.write', 'document.write'),
        (r'window\.location\s*=', 'location redirect'),
    ]

    JS_EVENTS = [
        'onclick', 'onmouseover', 'onload', 'onerror', 'onfocus', 'onblur', 'onsubmit',
    ]

    HOMOGLYPH_MAP = {
        '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
        '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
    }

    BRANDS = ['paypal', 'apple', 'google', 'microsoft', 'amazon', 'facebook', 'netflix']

    def scan(self, raw_html: str) -> HiddenContentReport:
        report = HiddenContentReport()
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(raw_html, "html.parser")
        except ImportError:
            return report

        self._detect_zero_width(raw_html, report)
        self._detect_css_hidden(soup, report)
        self._detect_invisible_iframes(soup, report)
        self._detect_href_mismatch(soup, report)
        self._detect_base64(raw_html, soup, report)
        self._detect_tracking_pixels(soup, report)
        self._detect_js_handlers(soup, report)
        self._detect_meta_refresh(soup, report)
        self._detect_obfuscated_js(soup, report)
        self._detect_form_hijack(soup, report)
        self._detect_homoglyphs(soup, report)
        self._detect_svg_scripts(soup, report)

        all_t = report.hidden_links + report.hidden_scripts + report.tracking_pixels + report.other_threats
        report.total_threats_found = len(all_t)
        report.all_extracted_urls = list(set(t.extracted_url for t in all_t if t.extracted_url))
        high = sum(1 for t in all_t if t.risk_level == "High")
        med = sum(1 for t in all_t if t.risk_level == "Medium")
        if high >= 3: report.risk_summary = "Critical"
        elif high >= 1: report.risk_summary = "High"
        elif med >= 1: report.risk_summary = "Medium"
        elif report.total_threats_found > 0: report.risk_summary = "Low"
        return report

    def _detect_zero_width(self, html, report):
        for char, name in self.ZERO_WIDTH_CHARS.items():
            if char in html:
                pos = html.index(char)
                ctx = html[max(0,pos-30):pos+30]
                report.hidden_links.append(HiddenThreat("zero_width", "High",
                    f"Zero-width char ({name}) may obfuscate URL", repr(ctx)))

    def _detect_css_hidden(self, soup, report):
        for link in soup.find_all("a", href=True):
            style = link.get("style", "")
            for pat, name in self.HIDING_CSS:
                if re.search(pat, style, re.I):
                    report.hidden_links.append(HiddenThreat("css_hidden", "High",
                        f"Link hidden via {name}: {link['href'][:80]}", str(link)[:200], link["href"]))
                    break

    def _detect_invisible_iframes(self, soup, report):
        for iframe in soup.find_all("iframe"):
            style = iframe.get("style", "")
            w, h = iframe.get("width", ""), iframe.get("height", "")
            if w in ("0","1") or h in ("0","1") or re.search(r'display\s*:\s*none', style, re.I):
                report.hidden_links.append(HiddenThreat("invisible_iframe", "High",
                    "Invisible iframe — drive-by download risk", str(iframe)[:200], iframe.get("src","")))

    def _detect_href_mismatch(self, soup, report):
        for link in soup.find_all("a", href=True):
            href, text = link["href"], link.get_text(strip=True)
            if not href.startswith(("http://","https://")): continue
            m = re.match(r'^(?:https?://)?([a-zA-Z0-9][\w.-]+\.[a-zA-Z]{2,})', text)
            if m:
                disp = '.'.join(m.group(1).lower().split('.')[-2:])
                try: actual = '.'.join(urlparse(href).hostname.lower().split('.')[-2:])
                except: continue
                if disp != actual:
                    report.hidden_links.append(HiddenThreat("href_mismatch", "High",
                        f"Text shows '{m.group(1)}' but links to '{urlparse(href).hostname}'",
                        f'<a href="{href[:80]}">{text[:60]}</a>', href))

    def _detect_base64(self, html, soup, report):
        for m in re.finditer(r'data:text/html[^;]*;base64,([A-Za-z0-9+/=]{20,})', html, re.I):
            try: decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")[:200]
            except: decoded = "(decode error)"
            report.hidden_scripts.append(HiddenThreat("base64_payload", "High",
                "Base64-encoded HTML payload in data: URI", decoded))

    def _detect_tracking_pixels(self, soup, report):
        for img in soup.find_all("img"):
            w, h = img.get("width",""), img.get("height","")
            style = img.get("style", "")
            if (w in ("0","1","1px") and h in ("0","1","1px")) or re.search(r'display\s*:\s*none', style, re.I):
                report.tracking_pixels.append(HiddenThreat("tracking_pixel", "Medium",
                    "1x1 tracking pixel — confirms email open", str(img)[:200], img.get("src","")))

    def _detect_js_handlers(self, soup, report):
        for handler in self.JS_EVENTS:
            for el in soup.find_all(attrs={handler: True}):
                report.hidden_scripts.append(HiddenThreat("js_handler", "High",
                    f"JS event '{handler}' on <{el.name}>", f'{handler}="{el[handler][:100]}"'))

    def _detect_meta_refresh(self, soup, report):
        for meta in soup.find_all("meta", attrs={"http-equiv": re.compile("refresh", re.I)}):
            content = meta.get("content", "")
            m = re.search(r'url\s*=\s*["\']?([^"\';]+)', content, re.I)
            url = m.group(1) if m else ""
            report.hidden_links.append(HiddenThreat("meta_refresh", "Medium",
                f"Auto-redirect to: {url[:80]}", str(meta)[:200], url))

    def _detect_obfuscated_js(self, soup, report):
        for s in soup.find_all("script"):
            content = s.string or ""
            for pat, name in self.JS_OBFUSCATION:
                if re.search(pat, content):
                    report.hidden_scripts.append(HiddenThreat("obfuscated_js", "High",
                        f"Obfuscated JS: {name}", content[:200]))
                    break

    def _detect_form_hijack(self, soup, report):
        for form in soup.find_all("form"):
            action = form.get("action", "")
            if action.startswith(("http://","https://")):
                sens = [i.get("type","") for i in form.find_all("input")
                        if i.get("type","").lower() in ("password","email","tel")]
                if sens:
                    report.hidden_links.append(HiddenThreat("form_hijack", "High",
                        f"Credential form submits to {urlparse(action).hostname} ({', '.join(sens)})",
                        str(form)[:300], action))

    def _detect_homoglyphs(self, soup, report):
        text = soup.get_text()
        for char, latin in self.HOMOGLYPH_MAP.items():
            if char in text:
                pos = text.index(char)
                ctx = text[max(0,pos-15):pos+15].lower()
                norm = ctx
                for h, l in self.HOMOGLYPH_MAP.items(): norm = norm.replace(h, l)
                for brand in self.BRANDS:
                    if brand in norm and brand not in ctx:
                        report.other_threats.append(HiddenThreat("homoglyph", "High",
                            f"Homoglyph spoofing of '{brand}'", f"'{ctx}' -> '{norm}'"))
                        break

    def _detect_svg_scripts(self, soup, report):
        for svg in soup.find_all("svg"):
            for s in svg.find_all("script"):
                report.hidden_scripts.append(HiddenThreat("svg_script", "High",
                    "Script inside <svg>", str(s)[:200]))
            for h in self.JS_EVENTS:
                if svg.get(h):
                    report.hidden_scripts.append(HiddenThreat("svg_handler", "High",
                        f"SVG has '{h}' handler", f'{h}="{svg[h][:100]}"'))
