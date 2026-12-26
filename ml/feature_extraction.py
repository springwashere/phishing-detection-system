"""
feature_extraction.py
=====================
Extracts ~30 lexical/structural features from a URL for ML classification.
All features are computed locally (no network calls) for fast-path inference.

Network-dependent features (redirect resolution, shortener expansion) are
handled asynchronously and are NOT part of this module.
"""

import re
import math
import base64
import string
from urllib.parse import urlparse, unquote, parse_qs


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Keywords that are ONLY suspicious when combined with other phishing signals.
# On their own (e.g. on a well-known domain), "login" is perfectly normal.
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "account", "secure", "banking", "confirm",
    "password", "signin", "signup", "wp-content", "wp-admin", "ebayisapi",
    "paypal", "support", "service", "validation", "alert", "notification",
    "suspend", "restore", "unusual", "locked", "expired", "reactivate",
    "billing", "invoice", "refund", "wallet", "credential", "usps", "shipping", "parcel",
]

# High-confidence phishing keywords — rarely appear in legitimate URLs
HIGH_RISK_KEYWORDS = [
    "wp-content", "wp-admin", "ebayisapi", "credential", "suspend",
    "reactivate", "unusual", "locked", "expired", "refund",
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "buzz", "pw", "ga", "ml", "cf", "gq", "work",
    "click", "link", "info", "online", "site", "icu", "fun", "monster",
    "rest", "surf", "cam", "life", "shop", "digital",
}

# Well-known legitimate second-level domains (SLDs) used by large organizations.
# URLs on these domains should get a significant credibility boost.
KNOWN_LEGITIMATE_SLDS = {
    # Tech giants
    "google.com", "microsoft.com", "apple.com", "amazon.com", "meta.com",
    "facebook.com", "youtube.com", "github.com", "gitlab.com", "linkedin.com",
    "twitter.com", "x.com", "instagram.com", "whatsapp.com",
    # Cloud / SSO providers
    "microsoftonline.com", "azure.com", "azurewebsites.net",
    "amazonaws.com", "aws.amazon.com", "cloudflare.com",
    "okta.com", "auth0.com", "onelogin.com",
    # Enterprise / Education
    "salesforce.com", "oracle.com", "ibm.com", "sap.com",
    "atlassian.com", "atlassian.net", "slack.com", "zoom.us",
    "dropbox.com", "adobe.com", "notion.so",
    # India enterprise / education
    "onwingspan.com", "infosys.com", "wipro.com", "tcs.com", "hcltech.com",
    "nptel.ac.in", "edx.org", "coursera.org", "udemy.com",
    # Finance (legitimate)
    "bankofamerica.com", "chase.com", "citi.com", "wellsfargo.com",
    "paypal.com", "stripe.com", "razorpay.com",
    # Social / Email
    "reddit.com", "discord.com", "telegram.org", "signal.org",
    "protonmail.com", "outlook.com", "yahoo.com",
    # E-commerce
    "shopify.com", "ebay.com", "flipkart.com", "myntra.com",
    # Docker / Dev
    "docker.io", "docker.com", "npmjs.com", "pypi.org",
    # CDN / Hosting
    "fastly.com", "akamai.com", "netlify.app", "vercel.app",
    "herokuapp.com", "godaddy.com", "namecheap.com",
    # Government
    "gov.in", "nic.in", "gov.uk", "gov.au",
}

# Known URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
}

# Free hosting / platform domains where subdomains are user-controlled.
# These must NEVER receive a blanket safe pass because anyone can create
# a subdomain on them.
FREE_HOSTING_DOMAINS = {
    # Website builders
    "webflow.io", "wixsite.com", "weebly.com", "squarespace.com",
    "carrd.co", "strikingly.com", "webnode.com", "jimdo.com",
    "wordpress.com", "ghost.io", "typedream.app",
    # Cloud / PaaS hosting
    "netlify.app", "vercel.app", "herokuapp.com", "fly.dev",
    "railway.app", "render.com", "glitch.me", "replit.dev",
    "azurewebsites.net", "web.app", "firebaseapp.com",
    "cloudflare.pages.dev", "pages.dev",
    # Code hosting pages
    "github.io", "gitlab.io", "bitbucket.io",
    # Google Sites / Blogger
    "sites.google.com", "blogspot.com", "blogger.com",
    # Form / survey builders (used for credential harvesting)
    "forms.gle", "typeform.com", "jotform.com",
    # Other
    "notion.site", "substack.com",
}

# Characters commonly used in homoglyph attacks (Cyrillic look-alikes)
HOMOGLYPH_CHARS = set("аеорсухАВЕКМНОРСТХ")  # Cyrillic chars that look Latin


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _get_registered_domain(hostname: str) -> str:
    """
    Extract the registered domain (SLD + TLD) from a hostname.
    e.g. "infyspringboard.onwingspan.com" -> "onwingspan.com"
         "accounts.google.com" -> "google.com"
         "www.bankofamerica.com" -> "bankofamerica.com"
    """
    parts = hostname.split(".")
    if len(parts) >= 2:
        # Handle common multi-part TLDs
        multi_tlds = {"co.uk", "co.in", "ac.in", "org.uk", "gov.uk",
                      "gov.in", "com.au", "co.jp", "co.kr", "com.br",
                      "org.in", "net.in", "com.my", "com.sg"}
        if len(parts) >= 3:
            candidate = ".".join(parts[-2:])
            if candidate in multi_tlds:
                return ".".join(parts[-3:])
        return ".".join(parts[-2:])
    return hostname


def extract_features(url: str) -> dict:
    """
    Extract ~30 lexical/structural features from a *single* URL.

    Returns a flat dict of {feature_name: numeric_value} suitable for
    direct consumption by scikit-learn / XGBoost.
    """
    # Pre-process: decode any percent-encoding once
    decoded_url = unquote(url)
    parsed = urlparse(decoded_url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    # Domain breakdown (simple, no external lib needed)
    domain_parts = hostname.rsplit(".", 2) if hostname else []
    tld = domain_parts[-1] if domain_parts else ""
    # For multi-part TLDs like .co.uk we still just grab last segment – good enough
    subdomain_tokens = hostname.split(".")
    subdomain_count = max(0, len(subdomain_tokens) - 2)

    # Registered domain for legitimacy checks
    registered_domain = _get_registered_domain(hostname)

    # ── Brand impersonation detection ────────────────────────────────
    # Check if a well-known brand name appears in a subdomain but the
    # registered domain is NOT the brand's actual domain.
    brand_names = {
        "paypal", "apple", "microsoft", "google", "amazon", "netflix",
        "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
        "citibank", "dropbox", "linkedin", "twitter", "usps", "fedex", "ups", "dhl",
        # Crypto exchanges (high-value phishing targets)
        "kucoin", "binance", "coinbase", "metamask", "kraken", "crypto",
        "bitfinex", "bybit", "okx", "huobi", "gemini", "blockchain",
        # Additional finance
        "hsbc", "barclays", "revolut", "wise", "venmo", "zelle",
        "robinhood", "fidelity", "schwab", "etrade",
    }
    brand_in_subdomain = 0
    if subdomain_count > 0:
        sub_part = ".".join(subdomain_tokens[:-2])  # everything except SLD.TLD
        for brand in brand_names:
            if brand in sub_part and brand not in registered_domain:
                brand_in_subdomain = 1
                break

    # ── Free hosting platform detection ──────────────────────────────
    is_free_hosting = 1 if registered_domain in FREE_HOSTING_DOMAINS else 0

    # ── Typosquatting detection (edit-distance) ──────────────────────
    # Check if any token in the hostname is a near-miss of a known brand.
    # This catches misspellings like "kucoiin" (kucoin), "paypa1" (paypal),
    # "amaz0n" (amazon), "micros0ft" (microsoft), etc.
    has_typosquat = 0
    typosquat_brand = None
    # Split the full subdomain portion into tokens for analysis
    hostname_tokens = hostname.replace(".", "-").split("-")
    for token in hostname_tokens:
        if len(token) < 3:  # skip very short tokens
            continue
        for brand in brand_names:
            if token == brand:  # exact match is brand_in_subdomain, not typosquat
                continue
            # Only check tokens of similar length to the brand (±2 chars)
            if abs(len(token) - len(brand)) > 2:
                continue
            dist = _levenshtein_distance(token, brand)
            if dist <= 2 and dist > 0:
                has_typosquat = 1
                typosquat_brand = brand
                break
        if has_typosquat:
            break

    # ── Combo feature: free hosting + phishing indicators ────────────
    phishing_keywords_in_subdomain = 0
    if is_free_hosting and subdomain_count > 0:
        sub_part_lower = ".".join(subdomain_tokens[:-2]).lower()
        phishing_kws = {"login", "signin", "verify", "secure", "account",
                        "update", "confirm", "password", "auth", "wallet"}
        phishing_keywords_in_subdomain = 1 if any(
            kw in sub_part_lower for kw in phishing_kws
        ) else 0

    free_hosting_phishing_combo = 1 if (
        is_free_hosting and (
            has_typosquat or brand_in_subdomain or
            phishing_keywords_in_subdomain
        )
    ) else 0

    # ── Suspicious keyword analysis (context-aware) ──────────────────
    url_lower = decoded_url.lower()
    sus_kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)
    high_risk_kw_count = sum(1 for kw in HIGH_RISK_KEYWORDS if kw in url_lower)

    # Is this a known legitimate domain?
    is_known_legit = 1 if registered_domain in KNOWN_LEGITIMATE_SLDS else 0

    # Context-aware keyword suspiciousness:
    # On known-legitimate domains, normal auth keywords (login, signin, etc.)
    # should NOT count as suspicious. Only high-risk keywords matter.
    if is_known_legit:
        # On a known domain, only count genuinely suspicious keywords
        effective_kw_score = high_risk_kw_count
    else:
        effective_kw_score = sus_kw_count

    # ── Hostname randomness vs. real words ───────────────────────────
    # Legitimate domains tend to have recognizable words; phishing domains
    # often use random character sequences.
    consonant_streak = _max_consonant_streak(hostname.split(".")[0] if hostname else "")

    # ── Path analysis ────────────────────────────────────────────────
    # Check for file extensions commonly used in phishing
    phishing_extensions = {".php", ".asp", ".aspx", ".cgi", ".htm"}
    has_phishing_ext = 1 if any(path.lower().endswith(ext) for ext in phishing_extensions) else 0

    features = {
        # ── Length-based ──────────────────────────────────────────────
        "url_length":            len(decoded_url),
        "hostname_length":       len(hostname),
        "path_length":           len(path),
        "query_length":          len(query),

        # ── Count-based ──────────────────────────────────────────────
        "dot_count":             decoded_url.count("."),
        "hyphen_count":          decoded_url.count("-"),
        "at_symbol":             1 if "@" in decoded_url else 0,
        "special_char_count":    len(re.findall(r"[?&=#%!~]", decoded_url)),
        "digit_count":           sum(c.isdigit() for c in decoded_url),
        "digit_ratio":           _safe_ratio(
                                     sum(c.isdigit() for c in hostname),
                                     len(hostname),
                                 ),
        "subdomain_count":       subdomain_count,

        # ── Security / Protocol ──────────────────────────────────────
        "is_https":              1 if parsed.scheme == "https" else 0,
        "has_ip_address":        1 if re.search(
                                     r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
                                     hostname,
                                 ) else 0,

        # ── Path / Query structure ───────────────────────────────────
        "path_depth":            path.strip("/").count("/") + (1 if path.strip("/") else 0),
        "has_double_slash_redir": 1 if "//" in path else 0,

        # ── Entropy & randomness ─────────────────────────────────────
        "domain_entropy":        _shannon_entropy(hostname),
        "path_entropy":          _shannon_entropy(path),

        # ── Keyword / pattern signals (CONTEXT-AWARE) ────────────────
        "suspicious_keyword_count": effective_kw_score,
        "is_suspicious_tld":     1 if tld in SUSPICIOUS_TLDS else 0,

        # ── Obfuscation signals ──────────────────────────────────────
        "is_homoglyph":          _check_homoglyph(decoded_url),
        "is_shortener":          1 if hostname in SHORTENER_DOMAINS else 0,
        "has_data_uri":          1 if decoded_url.lower().startswith(("data:", "javascript:")) else 0,
        "has_base64_segment":    _has_base64(decoded_url),

        # ── NEW: Legitimacy signals (reduce false positives) ─────────
        "is_known_domain":       is_known_legit,
        "brand_in_subdomain":    brand_in_subdomain,
        "has_phishing_extension": has_phishing_ext,
        "consonant_streak":      consonant_streak,
        "hyphen_in_domain":      hostname.count("-"),
        "domain_has_brand_keyword": 1 if any(
            b in registered_domain for b in brand_names
        ) and registered_domain not in KNOWN_LEGITIMATE_SLDS else 0,
        "tld_domain_mismatch":   1 if (
            tld in SUSPICIOUS_TLDS and any(b in hostname for b in brand_names)
        ) else 0,

        # ── Hosting platform & typosquat signals ─────────────────────
        # "is_free_hosting":       is_free_hosting,
        # "has_typosquat":         has_typosquat,
        # "free_hosting_phishing_combo": free_hosting_phishing_combo,
    }

    return features


def extract_features_array(url: str) -> list:
    """Return feature values as a list (preserving key order from dict)."""
    return list(extract_features(url).values())


def get_feature_names() -> list[str]:
    """Return the ordered list of feature names (matches extract_features key order)."""
    # Call with a dummy URL just to get the keys
    return list(extract_features("https://example.com").keys())


# ---------------------------------------------------------------------------
# Obfuscation resolution (lexical / computational only – no network)
# ---------------------------------------------------------------------------

def resolve_obfuscation(url: str) -> str:
    """
    Apply *local* de-obfuscation transformations that don't require network.

    - Decode percent-encoding
    - Strip zero-width Unicode characters
    - Decode obvious Base64 segments in the path

    Network-dependent resolution (redirects, shortener expansion) is handled
    asynchronously by the backend – NOT here.
    """
    # 1) Percent-decode
    url = unquote(url)

    # 2) Strip zero-width characters used to break pattern matching
    zero_width = "\u200b\u200c\u200d\ufeff\u00ad"
    for ch in zero_width:
        url = url.replace(ch, "")

    # 3) Attempt Base64 decode of path segments that look encoded
    parsed = urlparse(url)
    new_segments = []
    for segment in parsed.path.split("/"):
        decoded = _try_base64_decode(segment)
        new_segments.append(decoded if decoded else segment)
    # Reconstruct (only if something changed)
    new_path = "/".join(new_segments)
    if new_path != parsed.path:
        url = parsed._replace(path=new_path).geturl()

    return url


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    length = len(text)
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _safe_ratio(numerator: float, denominator: float) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _check_homoglyph(url: str) -> int:
    """
    Return 1 if the URL contains characters outside basic ASCII that may be
    used for homoglyph spoofing (e.g. Cyrillic 'а' pretending to be Latin 'a').
    """
    for ch in url:
        if ch in HOMOGLYPH_CHARS:
            return 1
    try:
        url.encode("ascii")
        return 0
    except UnicodeEncodeError:
        return 1


def _has_base64(url: str) -> int:
    """Heuristic: does the URL contain a path/query segment that looks like Base64?

    We check individual path segments (split by '/') rather than the whole URL,
    because '/' is a valid base64 char and matching across path separators causes
    false positives on normal URLs like '/learnmagica/webPage/index.html'.
    """
    parsed = urlparse(url)
    # Check each path segment and query string individually
    segments = parsed.path.split("/") + [parsed.query, parsed.fragment]
    # Match 24+ alphanumeric chars (base64 segments are multiples of 4)
    b64_pattern = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
    for seg in segments:
        if not seg or len(seg) < 24:
            continue
        if b64_pattern.search(seg):
            return 1
    # Also check for data: URIs with base64 content
    if re.search(r"data:[^;]*;base64,", url, re.I):
        return 1
    return 0


def _try_base64_decode(segment: str) -> str | None:
    """Try to base64-decode a path segment. Return decoded string or None."""
    if len(segment) < 16:
        return None
    try:
        decoded = base64.b64decode(segment, validate=True).decode("utf-8", errors="ignore")
        # Sanity: decoded text should be mostly printable
        if sum(c in string.printable for c in decoded) / max(len(decoded), 1) > 0.8:
            return decoded
    except Exception:
        pass
    return None


def _max_consonant_streak(text: str) -> int:
    """
    Return the longest consecutive consonant streak in text.
    High values suggest auto-generated/random domain names.
    """
    vowels = set("aeiou")
    max_streak = 0
    current = 0
    for ch in text.lower():
        if ch.isalpha() and ch not in vowels:
            current += 1
            max_streak = max(max_streak, current)
        else:
            current = 0
    return max_streak


def _levenshtein_distance(s1: str, s2: str) -> int:
    """
    Compute the Levenshtein edit distance between two strings.
    Used for typosquatting detection (e.g. 'kucoiin' vs 'kucoin' = distance 1).
    """
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            # Insertion, deletion, substitution
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (0 if c1 == c2 else 1)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]
