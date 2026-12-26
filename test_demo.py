"""
PhishGuard — Consolidated Demo Test Suite
==========================================
Run this script to verify that all critical API endpoints are working.

Usage:
    python test_demo.py              # Test against localhost:8000
    python test_demo.py --api URL    # Test against a custom API URL

Requirements:
    - Backend must be running: py -m uvicorn backend.main:app --reload --port 8000
    - pip install requests
"""

import sys
import time
import argparse
import os

# Fix Windows encoding for Unicode output
os.environ.setdefault("PYTHONIOENCODING", "utf-8")

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

import requests

# ── Configuration ────────────────────────────────────────────────────────────

API_BASE = "http://localhost:8000"

import random
import string

# ---------------------------------------------------------------------------
# Dynamic URL generators — produce unique test data on every run
# ---------------------------------------------------------------------------

_SAFE_DOMAINS = [
    "github.com", "stackoverflow.com", "wikipedia.org", "nytimes.com",
    "reactjs.org", "developer.mozilla.org", "docs.python.org", "npmjs.com",
    "medium.com", "reddit.com", "bbc.com", "cnn.com", "youtube.com",
    "linkedin.com", "microsoft.com", "apple.com", "google.com",
    "aws.amazon.com", "gitlab.com", "slack.com",
]

_SAFE_PATHS = [
    "/trending", "/questions", "/docs", "/about", "/en-US/", "/blog",
    "/help", "/status", "/careers", "/pricing", "/features", "/community",
    "/getting-started", "/tutorials", "/reference", "/search",
]

_PHISHING_BRANDS = ["paypal", "netflix", "microsoft", "apple", "chase", "wellsfargo", "google", "amazon", "facebook", "instagram"]
_PHISHING_TLDS = [".xyz", ".top", ".buzz", ".tk", ".ml", ".cf", ".gq", ".pw", ".click", ".site"]
_PHISHING_WORDS = ["secure", "login", "verify", "update", "billing", "account", "confirm", "alert", "suspend", "credential"]
_PHISHING_PATHS = ["/login", "/signin", "/verify", "/update", "/confirm", "/account/security", "/auth", "/validate"]


def _rand_hex(n=4):
    return ''.join(random.choices(string.hexdigits[:16], k=n))


def _generate_safe_urls(count=2):
    """Generate unique safe URLs from known-legitimate domains with random paths."""
    urls = set()
    while len(urls) < count:
        domain = random.choice(_SAFE_DOMAINS)
        path = random.choice(_SAFE_PATHS)
        urls.add(f"https://{domain}{path}")
    return list(urls)


def _generate_phishing_urls(count=3):
    """Generate unique phishing-like URLs with random brand + suspicious TLD combos."""
    urls = set()
    patterns = [
        # Pattern 1: brand-word.suspiciousTLD/path
        lambda: f"https://{random.choice(_PHISHING_BRANDS)}-{random.choice(_PHISHING_WORDS)}{random.choice(_PHISHING_TLDS)}{random.choice(_PHISHING_PATHS)}",
        # Pattern 2: word-brand-word.suspiciousTLD/path?id=random
        lambda: f"https://{random.choice(_PHISHING_WORDS)}-{random.choice(_PHISHING_BRANDS)}-{random.choice(_PHISHING_WORDS)}{random.choice(_PHISHING_TLDS)}{random.choice(_PHISHING_PATHS)}?id={_rand_hex(8)}",
        # Pattern 3: IP address based
        lambda: f"http://{random.randint(100,220)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}/admin/login.php?user=admin&token={_rand_hex(6)}",
        # Pattern 4: brand.fakeword.suspiciousTLD
        lambda: f"https://{random.choice(_PHISHING_BRANDS)}.{random.choice(_PHISHING_WORDS)}-center{random.choice(_PHISHING_TLDS)}{random.choice(_PHISHING_PATHS)}",
        # Pattern 5: long subdomain chain
        lambda: f"http://{random.choice(_PHISHING_WORDS)}.{random.choice(_PHISHING_BRANDS)}.{random.choice(_PHISHING_WORDS)}{random.choice(_PHISHING_TLDS)}{random.choice(_PHISHING_PATHS)}",
    ]
    while len(urls) < count:
        pattern = random.choice(patterns)
        urls.add(pattern())
    return list(urls)


def _generate_phishing_email():
    """Generate a random phishing email with varied subject and body."""
    subjects = [
        f"URGENT: Your account has been compromised - verify now! [{_rand_hex(4)}]",
        f"Security Alert: Unusual sign-in activity detected [{_rand_hex(4)}]",
        f"ACTION REQUIRED: Verify your identity immediately [{_rand_hex(4)}]",
        f"Your account will be suspended in 24 hours [{_rand_hex(4)}]",
        f"Unauthorized transaction on your account #{_rand_hex(6)}",
    ]
    bodies = [
        f"Dear Customer, We have detected unauthorized access to your account. "
        f"You must verify your identity immediately or your account will be permanently "
        f"suspended. Click here to verify: http://evil-verify-{_rand_hex(4)}.xyz/login. "
        f"This is your final warning before legal action is taken.",

        f"We noticed a sign-in attempt from an unrecognized device. If this was not you, "
        f"secure your account immediately at http://secure-{random.choice(_PHISHING_BRANDS)}-{_rand_hex(4)}.top/verify. "
        f"Failure to act within 12 hours will result in permanent account restriction.",

        f"Your recent transaction of ${random.randint(100,9999)}.{random.randint(10,99)} has been flagged. "
        f"If you did not authorize this, click here to dispute: http://{random.choice(_PHISHING_BRANDS)}-dispute-{_rand_hex(4)}.xyz/claim. "
        f"Refund reference: REF-{_rand_hex(8).upper()}",
    ]
    return {"subject": random.choice(subjects), "body": random.choice(bodies)}


def _generate_safe_email():
    """Generate a random safe email."""
    subjects = [
        f"Meeting notes from {random.choice(['Monday','Tuesday','Wednesday','Thursday','Friday'])}",
        f"Project update - Sprint {random.randint(10,50)}",
        f"Re: Q{random.randint(1,4)} roadmap discussion",
        f"Lunch plans for {random.choice(['today','tomorrow'])}?",
    ]
    bodies = [
        "Hi team, please find attached the meeting notes from yesterday's standup. Let me know if I missed anything.",
        "Just a quick update — the feature branch has been merged and CI is green. No action needed.",
        "Can everyone review the design doc and leave comments by end of day? Thanks!",
        "Sounds good, let's sync up after lunch. I'll book a room.",
    ]
    return {"subject": random.choice(subjects), "body": random.choice(bodies)}


# Generate fresh test data for this run
SAFE_URLS = _generate_safe_urls(2)
PHISHING_URLS = _generate_phishing_urls(3)
PHISHING_EMAIL = _generate_phishing_email()
SAFE_EMAIL = _generate_safe_email()


# ── Test Helpers ─────────────────────────────────────────────────────────────

passed = 0
failed = 0
total = 0


def test(name, condition, detail=""):
    """Simple test assertion."""
    global passed, failed, total
    total += 1
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"      -> {detail}")


# ── Test Suite ───────────────────────────────────────────────────────────────

def test_health():
    """Test 1: Health check endpoint."""
    print("\n--- Test 1: Health Check ---")
    try:
        r = requests.get(f"{API_BASE}/api/health", timeout=10)
        test("Health endpoint returns 200", r.status_code == 200)
        data = r.json()
        test("API status is 'healthy' or 'degraded'", data.get("status") in ("healthy", "degraded"), f"Got: {data.get('status')}")
        test("Models status present", "models" in data)
        models = data.get("models", {})
        test("URL classifier loaded", models.get("url_classifier") is True, f"Got: {models.get('url_classifier')}")
        test("GNN model loaded", models.get("gnn_model") is True, f"Got: {models.get('gnn_model')}")
        gnn_domains = models.get("gnn_domains_in_graph", 0)
        test(f"GNN graph has domains ({gnn_domains})", gnn_domains > 0, f"Got: {gnn_domains}")
        test("CNN model loaded", models.get("cnn_model") is True, f"Got: {models.get('cnn_model')}")
        cnn_anchors = models.get("cnn_brand_anchors", 0)
        test(f"CNN has brand anchors ({cnn_anchors})", cnn_anchors > 0, f"Got: {cnn_anchors}")
    except requests.ConnectionError:
        test("API is reachable", False, "Connection refused — is the backend running?")



def test_safe_urls():
    """Test 2: Safe URL scanning."""
    print("\n--- Test 2: Safe URL Scan ---")
    for url in SAFE_URLS:
        try:
            r = requests.post(f"{API_BASE}/api/check-url", json={"url": url}, timeout=15)
            test(f"Status 200 for {url}", r.status_code == 200)
            data = r.json()
            verdict = data.get("verdict", "")
            tier = data.get("tier", "")
            # Safe URLs should be Safe or at worst Suspicious (not BLOCK)
            test(
                f"Verdict is not BLOCK for {url}",
                tier != "BLOCK",
                f"Got verdict={verdict}, tier={tier}"
            )
        except requests.ConnectionError:
            test(f"Reachable for {url}", False, "Connection refused")


def test_phishing_urls():
    """Test 3: Phishing URL detection."""
    print("\n--- Test 3: Phishing URL Detection ---")
    for url in PHISHING_URLS:
        try:
            r = requests.post(f"{API_BASE}/api/check-url", json={"url": url}, timeout=15)
            test(f"Status 200 for {url}", r.status_code == 200)
            data = r.json()
            verdict = data.get("verdict", "")
            tier = data.get("tier", "")
            # Phishing URLs should trigger at least SUSPICIOUS tier
            test(
                f"Flagged as threat: {url}",
                tier in ("BLOCK", "WARNING", "SUSPICIOUS"),
                f"Got verdict={verdict}, tier={tier}"
            )
        except requests.ConnectionError:
            test(f"Reachable for {url}", False, "Connection refused")


def test_email_check():
    """Test 4: Email analysis."""
    print("\n--- Test 4: Email Analysis ---")
    
    # Test phishing email
    try:
        r = requests.post(
            f"{API_BASE}/api/check-email",
            json=PHISHING_EMAIL,
            timeout=15,
        )
        test("Phishing email: status 200", r.status_code == 200)
        data = r.json()
        test(
            "Phishing email: returns verdict",
            "verdict" in data,
            f"Response: {data}"
        )
        test("Phishing email: not an error", data.get("verdict") != "Error", f"Got: {data.get('verdict')}")
    except requests.ConnectionError:
        test("Email endpoint reachable", False, "Connection refused")

    # Test safe email
    try:
        r = requests.post(
            f"{API_BASE}/api/check-email",
            json=SAFE_EMAIL,
            timeout=15,
        )
        test("Safe email: status 200", r.status_code == 200)
        data = r.json()
        test("Safe email: returns verdict", "verdict" in data)
    except requests.ConnectionError:
        test("Email endpoint reachable (safe)", False, "Connection refused")


def test_url_explanation():
    """Test 5: URL explanation endpoint."""
    print("\n--- Test 5: URL Explanation ---")
    try:
        r = requests.post(
            f"{API_BASE}/api/explain-url",
            json={"url": "https://paypal-secure.xyz/login"},
            timeout=15,
        )
        test("Explain endpoint returns 200", r.status_code == 200)
        data = r.json()
        test("Returns explanation list", isinstance(data.get("explanation"), list))
        test("Returns top features", isinstance(data.get("top_features"), dict))
    except requests.ConnectionError:
        test("Explain endpoint reachable", False, "Connection refused")


def test_dashboard_stats():
    """Test 6: Dashboard endpoints."""
    print("\n--- Test 6: Dashboard Stats ---")
    try:
        r = requests.get(f"{API_BASE}/api/stats", timeout=10)
        test("Stats endpoint returns 200", r.status_code == 200)
        data = r.json()
        test("Returns total_scans", "total_scans" in data, f"Keys: {list(data.keys())}")
    except requests.ConnectionError:
        test("Dashboard stats reachable", False, "Connection refused")

    try:
        r = requests.get(f"{API_BASE}/api/recent-scans", timeout=10)
        test("Recent scans endpoint returns 200", r.status_code == 200)
    except requests.ConnectionError:
        test("Recent scans reachable", False, "Connection refused")


def test_latency():
    """Test 7: Inference latency."""
    print("\n--- Test 7: Latency Check ---")
    try:
        start = time.perf_counter()
        r = requests.post(
            f"{API_BASE}/api/check-url",
            json={"url": "https://github.com"},
            timeout=15,
        )
        elapsed = (time.perf_counter() - start) * 1000
        test("Response within 5 seconds", elapsed < 5000, f"Took {elapsed:.0f}ms")
        if r.status_code == 200:
            data = r.json()
            inference_ms = data.get("inference_time_ms", 0)
            test(f"Inference time: {inference_ms:.0f}ms", inference_ms < 2000, f"Inference: {inference_ms:.0f}ms")
    except requests.ConnectionError:
        test("Latency test reachable", False, "Connection refused")


def test_ensemble_integration():
    """Test 6b: GNN/CNN Ensemble Integration."""
    print("\n--- Test 6b: GNN/CNN Ensemble Integration ---")
    try:
        r = requests.post(
            f"{API_BASE}/api/check-url",
            json={"url": "https://paypal-secure.xyz/login"},
            timeout=15,
        )
        test("Ensemble endpoint returns 200", r.status_code == 200)
        data = r.json()
        breakdown = data.get("ensemble_breakdown", {})
        test("Ensemble breakdown present", bool(breakdown), f"Keys: {list(breakdown.keys())}")
        test("GNN in_graph field present", "gnn_in_graph" in breakdown, f"Keys: {list(breakdown.keys())}")
        models_used = data.get("models_used", [])
        test("Models used list present", len(models_used) > 0, f"Models: {models_used}")
    except requests.ConnectionError:
        test("Ensemble test reachable", False, "Connection refused")


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    global API_BASE

    parser = argparse.ArgumentParser(description="PhishGuard Demo Test Suite")
    parser.add_argument("--api", type=str, default="http://localhost:8000", help="Backend API base URL")
    args = parser.parse_args()
    API_BASE = args.api

    print("=" * 60)
    print("  PhishGuard - Demo Test Suite")
    print(f"  API: {API_BASE}")
    print("=" * 60)

    test_health()
    test_safe_urls()
    test_phishing_urls()
    test_email_check()
    test_url_explanation()
    test_ensemble_integration()
    test_dashboard_stats()
    test_latency()

    print("\n" + "=" * 60)
    print(f"  Results: {passed}/{total} passed, {failed} failed")
    print("=" * 60)

    if failed > 0:
        print(f"\n!!  {failed} test(s) failed. Review the output above.")
        sys.exit(1)
    else:
        print("\n** All tests passed! System is ready for demo.")
        sys.exit(0)


if __name__ == "__main__":
    main()
