"""
train_url_model.py
==================
Downloads real phishing + legitimate URL datasets and trains the
XGBoost + Random Forest ensemble classifier.

Datasets used (phishing - tried in order):
    1. Phishing.Database (GitHub) - ~780K+ active phishing URLs
    2. OpenPhish community feed   - ~300 active phishing URLs
    3. PhishTank (requires API key for reliable access)

Datasets used (legitimate):
    1. Tranco top 1M domains (tranco-list.eu)

Usage:
    cd phishing-detection-system
    python train_url_model.py                          # download data + train
    python train_url_model.py --synthetic              # fallback: synthetic data
    python train_url_model.py --data path.csv          # use custom CSV
    python train_url_model.py --skip-download          # reuse cached data
    python train_url_model.py --phishing-cap 10000     # limit phishing samples
    python train_url_model.py --legit-cap 10000        # limit legitimate samples
"""

import os
import sys
import io
import bz2
import csv
import json
import logging
import zipfile
import pandas as pd
import numpy as np
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

# Add project root to path so we can import ml.*
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from ml.feature_extraction import extract_features, get_feature_names
from ml.url_classifier import train_model, URLClassifier

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)

DATA_DIR = PROJECT_ROOT / "ml" / "data"

# ---------------------------------------------------------------------------
# Data source URLs
# ---------------------------------------------------------------------------

# Primary: Phishing.Database on GitHub (~780K+ active phishing URLs, updated daily)
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/mitchellkrogza/"
    "Phishing.Database/master/phishing-links-ACTIVE.txt"
)

# Secondary: OpenPhish community feed (~300 URLs, updated every 12 hours)
OPENPHISH_URL = "https://openphish.com/feed.txt"

# Tertiary: PhishTank (requires API key for reliable access)
PHISHTANK_CSV_BZ2_URL = "http://data.phishtank.com/data/online-valid.csv.bz2"

# Legitimate domains: Tranco top 1M
TRANCO_CSV_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"

USER_AGENT = "phishguard-training/1.0"


# ---------------------------------------------------------------------------
# Download helpers
# ---------------------------------------------------------------------------

def _download(url: str, desc: str, timeout: int = 120) -> bytes:
    """Download a URL and return raw bytes, with logging."""
    logger.info("Downloading %s from %s ...", desc, url)
    req = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=timeout) as resp:
        data = resp.read()
        size_mb = len(data) / (1024 * 1024)
        logger.info("  Downloaded %.1f MB", size_mb)
        return data


# ---------------------------------------------------------------------------
# Phishing URL sources
# ---------------------------------------------------------------------------

def download_phishing_database() -> list[str]:
    """
    Download from mitchellkrogza/Phishing.Database on GitHub.
    Returns list of phishing URLs.
    """
    cache_path = DATA_DIR / "phishing_db_active.txt"

    # Check cache (< 24h old)
    if cache_path.exists():
        age_hours = _file_age_hours(cache_path)
        if age_hours < 24:
            logger.info("Using cached Phishing.Database (%d hours old)", int(age_hours))
            urls = _read_url_list(cache_path)
            logger.info("  Loaded %d phishing URLs from cache", len(urls))
            return urls

    data = _download(PHISHING_DB_URL, "Phishing.Database (GitHub)")
    text = data.decode("utf-8", errors="replace")
    urls = [line.strip() for line in text.splitlines()
            if line.strip() and not line.startswith("#")]

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    cache_path.write_text("\n".join(urls), encoding="utf-8")
    logger.info("  Cached %d phishing URLs", len(urls))
    return urls


def download_openphish() -> list[str]:
    """Download from OpenPhish free community feed."""
    cache_path = DATA_DIR / "openphish_feed.txt"

    if cache_path.exists():
        age_hours = _file_age_hours(cache_path)
        if age_hours < 12:
            logger.info("Using cached OpenPhish feed (%d hours old)", int(age_hours))
            urls = _read_url_list(cache_path)
            logger.info("  Loaded %d phishing URLs from cache", len(urls))
            return urls

    data = _download(OPENPHISH_URL, "OpenPhish community feed")
    text = data.decode("utf-8", errors="replace")
    urls = [line.strip() for line in text.splitlines() if line.strip()]

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    cache_path.write_text("\n".join(urls), encoding="utf-8")
    logger.info("  Cached %d phishing URLs", len(urls))
    return urls


def download_phishtank(api_key: str | None = None) -> list[str]:
    """Download from PhishTank (may fail without API key due to rate limits)."""
    cache_path = DATA_DIR / "phishtank_raw.csv"

    if cache_path.exists():
        age_hours = _file_age_hours(cache_path)
        if age_hours < 24:
            logger.info("Using cached PhishTank data (%d hours old)", int(age_hours))
            df = pd.read_csv(cache_path)
            urls = df["url"].dropna().tolist()
            logger.info("  Loaded %d phishing URLs from cache", len(urls))
            return urls

    if api_key:
        url = f"http://data.phishtank.com/data/{api_key}/online-valid.csv.bz2"
    else:
        url = PHISHTANK_CSV_BZ2_URL

    compressed = _download(url, "PhishTank verified phishing DB")
    logger.info("Decompressing bz2 data...")
    csv_bytes = bz2.decompress(compressed)
    csv_text = csv_bytes.decode("utf-8", errors="replace")

    df = pd.read_csv(io.StringIO(csv_text))
    if "url" not in df.columns:
        raise ValueError(f"Unexpected PhishTank columns: {list(df.columns)}")

    if "verified" in df.columns:
        df = df[df["verified"] == "yes"]
    if "online" in df.columns:
        df = df[df["online"] == "yes"]

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    df.to_csv(cache_path, index=False)
    urls = df["url"].dropna().tolist()
    logger.info("  Cached %d phishing URLs", len(urls))
    return urls


def collect_phishing_urls(phishtank_key: str | None = None) -> list[str]:
    """
    Try multiple phishing sources in order of reliability.
    Combines all successful sources and deduplicates.
    """
    all_urls = []
    sources_succeeded = []

    # Source 1: Phishing.Database (most URLs, most reliable)
    try:
        urls = download_phishing_database()
        all_urls.extend(urls)
        sources_succeeded.append(f"Phishing.Database ({len(urls)} URLs)")
    except Exception as e:
        logger.warning("Phishing.Database download failed: %s", e)

    # Source 2: OpenPhish (small but reliable, no auth)
    try:
        urls = download_openphish()
        all_urls.extend(urls)
        sources_succeeded.append(f"OpenPhish ({len(urls)} URLs)")
    except Exception as e:
        logger.warning("OpenPhish download failed: %s", e)

    # Source 3: PhishTank (may be rate-limited without API key)
    try:
        urls = download_phishtank(api_key=phishtank_key)
        all_urls.extend(urls)
        sources_succeeded.append(f"PhishTank ({len(urls)} URLs)")
    except Exception as e:
        logger.warning("PhishTank download failed (expected without API key): %s", e)

    if not all_urls:
        raise RuntimeError(
            "All phishing data sources failed. Check your internet connection.\n"
            "Sources tried: Phishing.Database (GitHub), OpenPhish, PhishTank"
        )

    # Deduplicate
    unique_urls = list(set(all_urls))
    logger.info(
        "Phishing data collected: %d total, %d unique from: %s",
        len(all_urls), len(unique_urls), ", ".join(sources_succeeded),
    )
    return unique_urls


# ---------------------------------------------------------------------------
# Legitimate URL source (Tranco)
# ---------------------------------------------------------------------------

def download_tranco(n_domains: int = 10000) -> pd.DataFrame:
    """
    Download top legitimate domains from Tranco.
    Returns DataFrame with columns: url, label (0 = legitimate)
    """
    cache_path = DATA_DIR / "tranco_top1m.csv"

    if cache_path.exists():
        age_days = _file_age_hours(cache_path) / 24
        if age_days < 7:
            logger.info("Using cached Tranco list (%.1f days old)", age_days)
            df = pd.read_csv(cache_path, header=None, names=["rank", "domain"])
            df = df.head(n_domains)
            logger.info("  Using top %d domains", len(df))
            return _tranco_to_urls(df)

    zip_bytes = _download(TRANCO_CSV_ZIP_URL, "Tranco top 1M domains")

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_filename = zf.namelist()[0]
        with zf.open(csv_filename) as f:
            df = pd.read_csv(f, header=None, names=["rank", "domain"])

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    df.to_csv(cache_path, index=False, header=False)
    logger.info("  Cached %d domains", len(df))

    df = df.head(n_domains)
    return _tranco_to_urls(df)


def _tranco_to_urls(df: pd.DataFrame) -> pd.DataFrame:
    """Convert Tranco domain list into realistic, diverse URLs for training.

    Generates URLs with:
      - Enterprise subdomains (portal., auth., sso., learn., etc.)
      - Deep authentication paths (/web/auth/login, /signin/v2, etc.)
      - Banking/finance patterns (/online-banking/sign-in)
      - Cloud/SaaS patterns (/dashboard, /console, /admin)
      - Standard website paths
    This diversity is CRITICAL for reducing false positives on legitimate
    enterprise and authentication URLs.
    """
    rng = np.random.default_rng(42)

    # Standard website paths
    common_paths = [
        "/", "/about", "/contact", "/blog", "/news", "/help",
        "/products", "/pricing", "/docs", "/api", "/login",
        "/search?q=hello", "/user/profile", "/settings", "/dashboard",
        "/features", "/enterprise", "/security", "/privacy",
        "/terms", "/support/faq", "/blog/2024/post-title",
        "/download", "/careers", "/team", "/investors",
    ]

    # Authentication / SSO paths (perfectly normal on real domains)
    auth_paths = [
        "/login", "/signin", "/sign-in", "/auth/login", "/web/auth/login",
        "/web/en/login", "/web/auth/dashboard", "/sso/login",
        "/account/signin", "/accounts/login", "/auth/realms/master",
        "/oauth2/authorize", "/connect/authorize", "/signin/v2",
        "/online-banking/sign-in", "/secure/login", "/auth/token",
        "/identity/login", "/common/oauth2/v2.0/authorize",
        "/u/0/h", "/mail/u/0", "/user/security",
    ]

    # Enterprise subdomains (common on legitimate corporate sites)
    enterprise_prefixes = [
        "", "www.", "portal.", "auth.", "sso.", "login.",
        "accounts.", "mail.", "learn.", "secure.", "my.",
        "app.", "cloud.", "id.", "console.", "admin.",
        "classroom.", "myaccount.", "signin.", "online.",
    ]

    urls = []
    for domain in df["domain"]:
        domain = str(domain).strip()
        if not domain:
            continue
        n_variants = rng.integers(1, 4)  # 1-3 variants per domain
        for _ in range(n_variants):
            scheme = "https" if rng.random() > 0.03 else "http"
            roll = rng.random()
            if roll < 0.55:
                # Standard path, possibly with www prefix
                path = rng.choice(common_paths)
                prefix = "www." if rng.random() > 0.4 else ""
            elif roll < 0.80:
                # Authentication path (must be well-represented)
                path = rng.choice(auth_paths)
                prefix = rng.choice(enterprise_prefixes)
            else:
                # Enterprise subdomain with standard path
                path = rng.choice(common_paths + auth_paths)
                prefix = rng.choice(enterprise_prefixes)
            urls.append(f"{scheme}://{prefix}{domain}{path}")

    result = pd.DataFrame({"url": urls, "label": 0})
    logger.info("  Generated %d legitimate URLs from %d domains", len(result), len(df))
    return result


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _file_age_hours(path: Path) -> float:
    """Return file age in hours."""
    import time
    return (time.time() - path.stat().st_mtime) / 3600


def _read_url_list(path: Path) -> list[str]:
    """Read a text file with one URL per line."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return [line.strip() for line in text.splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Build combined dataset
# ---------------------------------------------------------------------------

def build_real_dataset(
    phishtank_key: str | None = None,
    phishing_cap: int | None = None,
    legit_cap: int | None = None,
) -> pd.DataFrame:
    """
    Download phishing + legitimate URLs and combine into a balanced dataset.
    """
    print("\n" + "=" * 60)
    print("  Downloading real-world datasets...")
    print("=" * 60 + "\n")

    # 1. Collect phishing URLs from all sources
    phish_urls = collect_phishing_urls(phishtank_key=phishtank_key)

    if phishing_cap and len(phish_urls) > phishing_cap:
        import random
        phish_urls = random.sample(phish_urls, phishing_cap)
        logger.info("Capped phishing URLs to %d successfully.", phishing_cap)

    phishing_df = pd.DataFrame({"url": phish_urls, "label": 1})

    # 2. Tranco legitimate domains
    n_legit_domains = max(len(phish_urls) // 2, 5000)
    if legit_cap:
        n_legit_domains = min(n_legit_domains, legit_cap)

    legit_df = download_tranco(n_domains=n_legit_domains)

    if legit_cap and len(legit_df) > legit_cap:
        legit_df = legit_df.sample(n=legit_cap, random_state=42).reset_index(drop=True)

    # 2b. Inject hardcoded enterprise/auth URLs to prevent false positives
    enterprise_urls = _generate_enterprise_urls()
    enterprise_df = pd.DataFrame({"url": enterprise_urls, "label": 0})
    legit_df = pd.concat([legit_df, enterprise_df], ignore_index=True)
    logger.info("  Added %d enterprise/auth URLs to legitimate set", len(enterprise_urls))

    # 3. Balance to ~1:1 ratio
    target_legit = len(phishing_df)
    if len(legit_df) > target_legit:
        legit_df = legit_df.sample(n=target_legit, random_state=42).reset_index(drop=True)
    elif len(legit_df) < target_legit:
        phishing_df = phishing_df.sample(n=len(legit_df), random_state=42).reset_index(drop=True)

    combined = pd.concat([phishing_df, legit_df], ignore_index=True)
    combined = combined.sample(frac=1, random_state=42).reset_index(drop=True)

    n_phish = int((combined["label"] == 1).sum())
    n_legit = int((combined["label"] == 0).sum())
    logger.info("Combined dataset: %d total (%d phishing, %d legitimate)", len(combined), n_phish, n_legit)

    # Save
    combined_path = DATA_DIR / "url_dataset.csv"
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    combined.to_csv(combined_path, index=False)
    logger.info("Saved combined dataset to %s", combined_path)

    return combined


def _generate_enterprise_urls() -> list[str]:
    """
    Generate a curated set of legitimate enterprise/auth URLs that the model
    must learn to classify as safe. These cover patterns that commonly trigger
    false positives.
    """
    urls = []

    # Real-world legitimate enterprise URLs (patterns that caused FPs)
    hardcoded = [
        # Indian enterprise / education platforms
        "https://infyspringboard.onwingspan.com/web/en/login",
        "https://infyspringboard.onwingspan.com/web/en/signup",
        "https://wingspan.infosys.com/dashboard",
        "https://launchpad.infosys.com/portal/login",
        "https://campus.tcs.com/auth/signin",
        "https://learning.wipro.com/account/login",
        # Major auth/login pages (Google)
        "https://accounts.google.com/signin",
        "https://accounts.google.com/signin/v2/identifier",
        "https://classroom.google.com/u/0/h",
        "https://myaccount.google.com/security",
        "https://mail.google.com/mail/u/0",
        "https://cloud.google.com/console",
        "https://console.cloud.google.com/home/dashboard",
        # Microsoft
        "https://login.microsoftonline.com/common",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "https://portal.azure.com/dashboard",
        "https://learn.microsoft.com/en-us/docs",
        "https://outlook.office.com/mail/inbox",
        "https://teams.microsoft.com/v2",
        "https://secure.aadcdn.microsoftonline-p.com/login",
        # AWS / Cloud providers
        "https://signin.aws.amazon.com/console",
        "https://console.aws.amazon.com/ec2/v2/home",
        "https://us-east-1.console.aws.amazon.com/s3/buckets",
        # Banking / Finance (legitimate login pages)
        "https://www.bankofamerica.com/online-banking/sign-in",
        "https://secure.chase.com/web/auth/dashboard",
        "https://online.citi.com/US/login.do",
        "https://www.wellsfargo.com/online-banking/sign-on",
        "https://www.paypal.com/signin",
        "https://www.paypal.com/myaccount/home",
        "https://dashboard.stripe.com/login",
        "https://razorpay.com/dashboard/signin",
        # Developer / SaaS SSO
        "https://id.atlassian.com/login",
        "https://auth.docker.io/token",
        "https://sso.godaddy.com/login",
        "https://app.slack.com/signin",
        "https://zoom.us/signin",
        "https://login.salesforce.com",
        "https://auth0.com/authorize",
        "https://identity.okta.com/login/login.htm",
        # Social media (auth pages)
        "https://www.facebook.com/login.php",
        "https://www.instagram.com/accounts/login",
        "https://twitter.com/i/flow/login",
        "https://www.linkedin.com/login",
        "https://discord.com/login",
        # E-commerce
        "https://www.amazon.com/ap/signin",
        "https://www.amazon.in/ap/signin",
        "https://www.flipkart.com/account/login",
        "https://www.ebay.com/signin",
    ]
    urls.extend(hardcoded)

    # Generate more variants: enterprise subdomains + auth paths on known domains
    known_domains = [
        "google.com", "microsoft.com", "apple.com", "amazon.com",
        "github.com", "salesforce.com", "oracle.com", "ibm.com",
        "infosys.com", "wipro.com", "tcs.com", "adobe.com",
        "atlassian.com", "slack.com", "zoom.us", "dropbox.com",
        "paypal.com", "stripe.com", "linkedin.com", "netflix.com",
        "spotify.com", "twitter.com", "facebook.com", "instagram.com",
        "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com",
    ]
    prefixes = ["", "www.", "portal.", "auth.", "sso.", "login.",
                "accounts.", "secure.", "my.", "learn.", "app.",
                "id.", "signin.", "online.", "cloud.", "console."]
    paths = ["/login", "/signin", "/sign-in", "/auth/login",
             "/web/en/login", "/web/auth/dashboard", "/account/signin",
             "/sso/login", "/online-banking/sign-in", "/dashboard",
             "/console", "/security", "/user/profile", "/settings"]

    rng = np.random.default_rng(42)
    for domain in known_domains:
        for _ in range(5):
            prefix = rng.choice(prefixes)
            path = rng.choice(paths)
            urls.append(f"https://{prefix}{domain}{path}")

    logger.info("Generated %d enterprise/auth URLs", len(urls))
    return urls


# ---------------------------------------------------------------------------
# Synthetic dataset fallback
# ---------------------------------------------------------------------------

def generate_synthetic_dataset(n_samples: int = 10000) -> pd.DataFrame:
    """Generate a synthetic dataset for fallback/offline training."""
    rng = np.random.default_rng(42)

    legitimate_domains = [
        "google.com", "youtube.com", "facebook.com", "amazon.com",
        "wikipedia.org", "twitter.com", "instagram.com", "linkedin.com",
        "reddit.com", "netflix.com", "microsoft.com", "apple.com",
        "github.com", "stackoverflow.com", "medium.com", "nytimes.com",
        "bbc.com", "cnn.com", "forbes.com", "bloomberg.com",
        "shopify.com", "zoom.us", "slack.com", "dropbox.com",
        "paypal.com", "stripe.com", "adobe.com", "salesforce.com",
        "oracle.com", "ibm.com", "intel.com", "nvidia.com",
        "spotify.com", "twitch.tv", "discord.com", "telegram.org",
        "whatsapp.com", "signal.org", "protonmail.com", "outlook.com",
        "yahoo.com", "bing.com", "duckduckgo.com", "brave.com",
        "cloudflare.com", "fastly.com", "akamai.com", "aws.amazon.com",
    ]

    legitimate_paths = [
        "/", "/about", "/contact", "/blog", "/news", "/help",
        "/products", "/pricing", "/docs", "/api", "/login",
        "/search?q=hello", "/user/profile", "/settings", "/dashboard",
    ]

    suspicious_tlds = [".xyz", ".tk", ".buzz", ".top", ".pw", ".ga", ".ml", ".cf", ".gq",
                       ".icu", ".click", ".link", ".online", ".site", ".fun"]

    phishing_keywords = [
        "login", "verify", "secure", "account", "update", "confirm",
        "banking", "password", "signin", "wallet", "credential",
        "suspend", "restore", "locked", "expired", "billing",
    ]

    urls, labels = [], []
    n_legit = n_samples // 2
    n_phish = n_samples - n_legit

    for _ in range(n_legit):
        domain = rng.choice(legitimate_domains)
        path = rng.choice(legitimate_paths)
        scheme = "https" if rng.random() > 0.05 else "http"
        url = f"{scheme}://{'www.' if rng.random() > 0.5 else ''}{domain}{path}"
        urls.append(url)
        labels.append(0)

    for _ in range(n_phish):
        pattern = rng.integers(0, 7)
        if pattern == 0:
            ip = f"{rng.integers(1,255)}.{rng.integers(0,255)}.{rng.integers(0,255)}.{rng.integers(0,255)}"
            url = f"http://{ip}/{rng.choice(phishing_keywords)}/index.html"
        elif pattern == 1:
            rand_domain = ''.join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"), size=rng.integers(5, 15)))
            url = f"http://{rand_domain}{rng.choice(suspicious_tlds)}/{rng.choice(phishing_keywords)}"
        elif pattern == 2:
            brand = rng.choice(["paypal", "apple", "microsoft", "netflix", "amazon", "google"])
            subs = ".".join([''.join(rng.choice(list("abcdefghijklmnopqrstuvwxyz"), size=rng.integers(3, 8))) for _ in range(rng.integers(2, 5))])
            kw = rng.choice(phishing_keywords)
            url = f"http://{subs}.{brand}-{kw}{rng.choice(suspicious_tlds)}/{kw}/verify.html"
        elif pattern == 3:
            brand = rng.choice(["paypal", "apple", "microsoft", "netflix", "amazon"])
            suffix = rng.choice(["-secure", "-login", "-verify", "-support", "-account"])
            url = f"https://{brand}{suffix}{rng.choice(suspicious_tlds)}/signin"
        elif pattern == 4:
            gibberish = ''.join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"), size=rng.integers(15, 30)))
            url = f"http://{gibberish}{rng.choice(suspicious_tlds)}/wp-content/login.php"
        elif pattern == 5:
            real = rng.choice(["google.com", "paypal.com", "apple.com"])
            evil = ''.join(rng.choice(list("abcdefghijklmnopqrstuvwxyz"), size=8))
            url = f"http://{real}@{evil}{rng.choice(suspicious_tlds)}/login"
        else:
            domain = ''.join(rng.choice(list("abcdefghijklmnopqrstuvwxyz"), size=10)) + ".com"
            kw = rng.choice(phishing_keywords)
            parts = '/'.join([''.join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"), size=rng.integers(5, 12))) for _ in range(rng.integers(4, 8))])
            url = f"http://{domain}/{parts}/{kw}.php"
        urls.append(url)
        labels.append(1)

    df = pd.DataFrame({"url": urls, "label": labels})
    return df.sample(frac=1, random_state=42).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    import argparse

    parser = argparse.ArgumentParser(description="Train PhishGuard URL Classifier")
    parser.add_argument("--data", type=str, default=None, help="Path to custom CSV dataset")
    parser.add_argument("--synthetic", action="store_true", help="Use synthetic data (fallback)")
    parser.add_argument("--samples", type=int, default=10000, help="Synthetic sample count")
    parser.add_argument("--skip-download", action="store_true", help="Skip download, use cached data")
    parser.add_argument("--phishtank-key", type=str, default=None,
                        help="PhishTank API key (optional, register at phishtank.org)")
    parser.add_argument("--phishing-cap", type=int, default=None, help="Max phishing URLs to use")
    parser.add_argument("--legit-cap", type=int, default=None, help="Max legitimate URLs to use")
    parser.add_argument("--test-predict", type=str, default=None, help="Test a URL after training")
    args = parser.parse_args()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = args.data
    default_csv = DATA_DIR / "url_dataset.csv"

    if csv_path is None:
        if args.synthetic:
            logger.info("Generating synthetic dataset with %d samples...", args.samples)
            df = generate_synthetic_dataset(n_samples=args.samples)
            df.to_csv(default_csv, index=False)
            csv_path = str(default_csv)

        elif args.skip_download and default_csv.exists():
            csv_path = str(default_csv)
            logger.info("Using cached dataset at %s", csv_path)

        else:
            try:
                build_real_dataset(
                    phishtank_key=args.phishtank_key,
                    phishing_cap=args.phishing_cap,
                    legit_cap=args.legit_cap,
                )
                csv_path = str(default_csv)
            except RuntimeError as e:
                logger.warning("Download failed: %s", e)
                logger.info("Falling back to synthetic dataset...")
                df = generate_synthetic_dataset(n_samples=args.samples)
                df.to_csv(default_csv, index=False)
                csv_path = str(default_csv)

    # ---- Train ----
    print("\n" + "=" * 60)
    print("  PhishGuard -- URL Classifier Training")
    print("=" * 60 + "\n")

    metrics = train_model(csv_path=csv_path)

    print("\n" + "=" * 60)
    print("  [OK] Training Complete!")
    print("=" * 60)
    print(f"  Accuracy  : {metrics['test_accuracy']:.4f}")
    print(f"  F1-Score  : {metrics['test_f1']:.4f}")
    print(f"  ROC-AUC   : {metrics['test_roc_auc']:.4f}")
    print(f"  CV F1     : {metrics['cv_f1_mean']:.4f} (+/-{metrics['cv_f1_std']:.4f})")
    print(f"  Samples   : {metrics['n_train'] + metrics['n_test']} "
          f"({metrics['n_phishing']} phishing, {metrics['n_legitimate']} legit)")
    print(f"  Confusion : {metrics['confusion_matrix']}")
    print("=" * 60 + "\n")

    # ---- Test predictions ----
    if args.test_predict:
        test_urls = [args.test_predict]
    else:
        test_urls = [
            # Should be SAFE
            "https://www.google.com/search?q=hello",
            "https://github.com/user/repo",
            "https://www.amazon.com/dp/B08N5WRWNW",
            "https://infyspringboard.onwingspan.com/web/en/login",
            "https://accounts.google.com/signin",
            "https://login.microsoftonline.com/common",
            "https://secure.chase.com/web/auth/dashboard",
            "https://www.bankofamerica.com/online-banking/sign-in",
            # Should be PHISHING
            "http://192.168.1.1/login/verify.php",
            "http://paypal-secure-login.xyz/signin?token=abc123",
            "http://xyzrandomchars123456.tk/wp-content/login.php",
        ]

    clf = URLClassifier()
    clf.load()

    print("\n[?] Sample Predictions:")
    print("-" * 80)
    for url in test_urls:
        result = clf.predict(url)
        marker = "[SAFE]" if result["verdict"] == "Safe" else "[PHISH]"
        print(f"  {marker:>7} ({result['confidence']:>6.2%}) | {url[:60]}")
    print("-" * 80)


if __name__ == "__main__":
    main()
