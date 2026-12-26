"""
Download brand logos using multiple fallback sources.
Saves PNG images to ml/logos/ for offline anchor generation.
"""
import urllib.request
import ssl
import os
from pathlib import Path

# Disable SSL verification for problematic sites
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

LOGO_DIR = Path(__file__).resolve().parent / "logos"
LOGO_DIR.mkdir(parents=True, exist_ok=True)

# Direct logo URLs from brand websites, CDNs, and Google favicons as fallback
BRAND_LOGOS = {
    "PayPal": [
        "https://www.paypalobjects.com/webstatic/icon/pp258.png",
        "https://www.google.com/s2/favicons?domain=paypal.com&sz=128",
    ],
    "Microsoft": [
        "https://c.s-microsoft.com/favicon.ico?v2",
        "https://www.google.com/s2/favicons?domain=microsoft.com&sz=128",
    ],
    "Apple": [
        "https://www.apple.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=apple.com&sz=128",
    ],
    "Google": [
        "https://www.google.com/images/branding/googlelogo/2x/googlelogo_color_272x92dp.png",
        "https://www.google.com/s2/favicons?domain=google.com&sz=128",
    ],
    "Amazon": [
        "https://www.amazon.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=amazon.com&sz=128",
    ],
    "Netflix": [
        "https://assets.nflxext.com/us/ffe/siteui/common/icons/nficon2016.png",
        "https://www.google.com/s2/favicons?domain=netflix.com&sz=128",
    ],
    "Facebook": [
        "https://www.facebook.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=facebook.com&sz=128",
    ],
    "Instagram": [
        "https://www.instagram.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=instagram.com&sz=128",
    ],
    "Chase": [
        "https://www.chase.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=chase.com&sz=128",
    ],
    "WellsFargo": [
        "https://www.wellsfargo.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=wellsfargo.com&sz=128",
    ],
    "BankOfAmerica": [
        "https://www.bankofamerica.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=bankofamerica.com&sz=128",
    ],
    "CitiBank": [
        "https://www.citi.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=citibank.com&sz=128",
    ],
    "USPS": [
        "https://www.usps.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=usps.com&sz=128",
    ],
    "DHL": [
        "https://www.dhl.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=dhl.com&sz=128",
    ],
    "FedEx": [
        "https://www.fedex.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=fedex.com&sz=128",
    ],
    "UPS": [
        "https://www.ups.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=ups.com&sz=128",
    ],
    "Dropbox": [
        "https://www.dropbox.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=dropbox.com&sz=128",
    ],
    "LinkedIn": [
        "https://www.linkedin.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=linkedin.com&sz=128",
    ],
    "Twitter": [
        "https://abs.twimg.com/favicons/twitter.3.ico",
        "https://www.google.com/s2/favicons?domain=twitter.com&sz=128",
    ],
    "Yahoo": [
        "https://www.yahoo.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=yahoo.com&sz=128",
    ],
    "Outlook": [
        "https://outlook.live.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=outlook.com&sz=128",
    ],
    "Office365": [
        "https://www.office.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=office.com&sz=128",
    ],
    "Adobe": [
        "https://www.adobe.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=adobe.com&sz=128",
    ],
    "DocuSign": [
        "https://www.docusign.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=docusign.com&sz=128",
    ],
    "Slack": [
        "https://a.slack-edge.com/80588/marketing/img/meta/favicon-32.png",
        "https://www.google.com/s2/favicons?domain=slack.com&sz=128",
    ],
    "Zoom": [
        "https://zoom.us/favicon.ico",
        "https://www.google.com/s2/favicons?domain=zoom.us&sz=128",
    ],
    "Spotify": [
        "https://www.scdn.co/i/_global/favicon.png",
        "https://www.google.com/s2/favicons?domain=spotify.com&sz=128",
    ],
    "eBay": [
        "https://www.ebay.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=ebay.com&sz=128",
    ],
    "Walmart": [
        "https://www.walmart.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=walmart.com&sz=128",
    ],
    "Target": [
        "https://www.target.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=target.com&sz=128",
    ],
    "Coinbase": [
        "https://www.coinbase.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=coinbase.com&sz=128",
    ],
    "Binance": [
        "https://www.binance.com/favicon.ico",
        "https://www.google.com/s2/favicons?domain=binance.com&sz=128",
    ],
}


def download_logo(brand, urls):
    out_path = LOGO_DIR / f"{brand}.png"
    if out_path.exists() and out_path.stat().st_size > 100:
        print(f"  SKIP {brand} (already exists)")
        return True

    for url in urls:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            })
            with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                data = resp.read()
                if len(data) > 100:  # valid image
                    with open(out_path, "wb") as f:
                        f.write(data)
                    print(f"  OK: {brand} — {len(data)} bytes from {url}")
                    return True
        except Exception as e:
            print(f"  RETRY {brand}: {e}")
            continue

    print(f"  FAILED: {brand} — all sources failed")
    return False


if __name__ == "__main__":
    print(f"Downloading {len(BRAND_LOGOS)} brand logos to {LOGO_DIR}\n")
    ok, fail = 0, 0
    for brand, urls in BRAND_LOGOS.items():
        if download_logo(brand, urls):
            ok += 1
        else:
            fail += 1
    print(f"\nDone: {ok} succeeded, {fail} failed")
