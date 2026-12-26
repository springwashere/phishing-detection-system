"""
PhishGuard — Visual CNN Brand Impersonation Detector
=====================================================
Uses MobileNetV3 for screenshot feature extraction and cosine similarity
matching to detect brand impersonation in phishing pages.

Anchor Strategy (Dynamic + Cached):
    Instead of relying on a fixed set of pre-generated brand anchors, this
    module dynamically identifies the brand being impersonated (from URL
    keywords, email context, or page title) and fetches the real brand's
    logo on-the-fly from Clearbit's logo API. Generated embeddings are
    cached to disk for instant reuse on subsequent requests.

    Flow:
    1. Detect brand from URL/email context (e.g., "paypal" in URL → PayPal)
    2. Check if anchor embedding is cached in memory or on disk
    3. If not cached: fetch logo from Clearbit → generate embedding → cache
    4. Compare screenshot embedding against brand anchor via cosine similarity
    5. If similarity > 85% AND domain doesn't match brand → impersonation

Pre-generated anchors from build_cnn_anchors.py are also loaded if available.
"""

import io
import re
import torch
import logging
import hashlib
import urllib.request
from PIL import Image
from pathlib import Path

# Load Torchvision (optional dependency)
try:
    import torchvision.transforms as transforms
    import torchvision.models as models
    import torch.nn.functional as F
    VISION_AVAILABLE = True
except ImportError:
    VISION_AVAILABLE = False

logger = logging.getLogger(__name__)


# ── Brand Detection ──────────────────────────────────────────────────────────

# Maps brand keywords (found in URLs/email) to their real domains
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "google": "google.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "citibank": "citibank.com",
    "usps": "usps.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "dropbox": "dropbox.com",
    "linkedin": "linkedin.com",
    "twitter": "twitter.com",
    "yahoo": "yahoo.com",
    "outlook": "outlook.com",
    "office365": "office.com",
    "adobe": "adobe.com",
    "docusign": "docusign.com",
    "slack": "slack.com",
    "zoom": "zoom.us",
    "spotify": "spotify.com",
    "ebay": "ebay.com",
    "walmart": "walmart.com",
    "target": "target.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
}


class VisualCNNClassifier:
    """
    Visual brand impersonation detector using MobileNetV3 for screenshot
    feature extraction and cosine similarity matching.

    Supports three anchor sources (checked in order):
    1. In-memory cache (fastest — already generated this session)
    2. Disk cache at ml/models/cnn_anchor_cache/ (persistent across restarts)
    3. Dynamic fetch from Clearbit logo API (on cache miss)

    Pre-generated anchors from build_cnn_anchors.py are loaded at startup
    as a baseline.
    """

    SIMILARITY_THRESHOLD = 0.85

    def __init__(self, model_dir: str = "ml/models/"):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model_dir = Path(model_dir)
        self.model = None
        self.preprocess = None

        # Pre-generated anchors (from build_cnn_anchors.py)
        self.anchor_path = self.model_dir / "cnn_anchors.pt"

        # Dynamic anchor cache
        self.cache_dir = self.model_dir / "cnn_anchor_cache"
        self.anchors = {}  # In-memory cache: {brand_domain: embedding_tensor}

    def load(self) -> bool:
        """Initialize MobileNetV3 backbone and load any existing anchors."""
        if not VISION_AVAILABLE:
            logger.warning("torchvision not installed; visual CNN classifier disabled.")
            return False

        try:
            logger.info("Initializing Visual CNN feature extractor...")

            # MobileNetV3-Small for fast inference
            self.model = models.mobilenet_v3_small(weights=models.MobileNet_V3_Small_Weights.DEFAULT)
            self.model.classifier = torch.nn.Identity()
            self.model.to(self.device)
            self.model.eval()

            self.preprocess = transforms.Compose([
                transforms.Resize(256),
                transforms.CenterCrop(224),
                transforms.ToTensor(),
                transforms.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
            ])

            # Load pre-generated anchors if available
            if self.anchor_path.exists():
                pre_anchors = torch.load(self.anchor_path, map_location=self.device, weights_only=True)
                # Convert brand names to domains for consistent keying
                for brand, emb in pre_anchors.items():
                    domain = BRAND_DOMAINS.get(brand.lower().replace(" ", ""), f"{brand.lower()}.com")
                    self.anchors[domain] = emb.to(self.device)
                logger.info(f"Loaded {len(pre_anchors)} pre-generated brand anchors.")

            # Load any cached dynamic anchors
            self._load_disk_cache()

            logger.info(f"Visual CNN classifier loaded successfully ({len(self.anchors)} anchors).")
            return True
        except Exception as e:
            logger.error(f"CNN initialization failed: {e}")
            return False

    # ── Brand Detection ──────────────────────────────────────────────────

    def detect_brand(self, url: str = "", email_sender: str = "", page_title: str = "") -> str | None:
        """
        Identify which brand a suspicious URL/email is trying to impersonate.
        Returns the brand's real domain (e.g., 'paypal.com') or None.
        """
        # Combine all context into one searchable string
        context = f"{url} {email_sender} {page_title}".lower()

        for keyword, domain in BRAND_DOMAINS.items():
            if keyword in context:
                return domain

        return None

    # ── Dynamic Anchor Generation ────────────────────────────────────────

    def _get_or_create_anchor(self, brand_domain: str) -> torch.Tensor | None:
        """
        Get anchor embedding for a brand. Checks:
        1. In-memory cache → 2. Disk cache → 3. Fetch from Clearbit + cache.
        """
        # 1. In-memory cache (instant)
        if brand_domain in self.anchors:
            return self.anchors[brand_domain]

        # 2. Disk cache
        cache_file = self.cache_dir / f"{self._safe_filename(brand_domain)}.pt"
        if cache_file.exists():
            try:
                emb = torch.load(cache_file, map_location=self.device, weights_only=True)
                self.anchors[brand_domain] = emb
                logger.info(f"Loaded cached anchor for {brand_domain}")
                return emb
            except Exception:
                pass

        # 3. Dynamic fetch from Clearbit logo API
        return self._fetch_and_cache_anchor(brand_domain)

    def _fetch_and_cache_anchor(self, brand_domain: str) -> torch.Tensor | None:
        """Download brand logo from Clearbit, generate embedding, and cache."""
        if self.model is None:
            return None

        logo_url = f"https://logo.clearbit.com/{brand_domain}"
        try:
            logger.info(f"Fetching brand logo for {brand_domain}...")
            req = urllib.request.Request(logo_url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=5) as response:
                img = Image.open(response).convert("RGB")

            # Generate normalized embedding
            tensor = self.preprocess(img).unsqueeze(0).to(self.device)
            with torch.no_grad():
                embedding = self.model(tensor)
                embedding = F.normalize(embedding, p=2, dim=1)

            # Cache to memory
            self.anchors[brand_domain] = embedding

            # Cache to disk for persistence
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            cache_file = self.cache_dir / f"{self._safe_filename(brand_domain)}.pt"
            torch.save(embedding, cache_file)

            logger.info(f"Generated and cached anchor for {brand_domain}")
            return embedding

        except Exception as e:
            logger.warning(f"Failed to fetch anchor for {brand_domain}: {e}")
            return None

    # ── Inference ────────────────────────────────────────────────────────

    def predict(
        self,
        screenshot_bytes: bytes,
        target_domain: str = None,
        url: str = "",
        email_sender: str = "",
        page_title: str = "",
    ) -> dict:
        """
        Compare page screenshot against brand anchor embeddings.

        If a brand is detected from context (URL, email, page title), only
        that brand's anchor is compared (faster + more accurate). Otherwise,
        compares against all loaded anchors.
        """
        if not VISION_AVAILABLE or self.model is None or not screenshot_bytes:
            return {
                "visual_threat": False,
                "confidence": 0.0,
                "matched_brand": None,
                "message": "CNN not available or no screenshot provided.",
            }

        try:
            # Generate embedding from screenshot
            image = Image.open(io.BytesIO(screenshot_bytes)).convert("RGB")
            input_tensor = self.preprocess(image).unsqueeze(0).to(self.device)

            with torch.no_grad():
                embedding = self.model(input_tensor)
                embedding = F.normalize(embedding, p=2, dim=1)

            # Step 1: Try to identify the impersonated brand from context
            detected_brand = self.detect_brand(url, email_sender, page_title)

            if detected_brand:
                # Dynamic anchor: fetch/cache the real brand's logo and compare
                anchor = self._get_or_create_anchor(detected_brand)
                if anchor is not None:
                    anchor = anchor.to(self.device).float()
                    if embedding.dim() == anchor.dim():
                        sim = F.cosine_similarity(embedding, anchor).item()

                        # Check if domain actually belongs to the brand
                        is_real_brand = self._domain_matches_brand(target_domain, detected_brand)

                        return {
                            "visual_threat": sim > self.SIMILARITY_THRESHOLD and not is_real_brand,
                            "confidence": round(sim, 4),
                            "matched_brand": detected_brand,
                            "brand_detected_from": "context",
                            "domain_is_legitimate": is_real_brand,
                            "message": (
                                f"Page visually matches {detected_brand} "
                                f"({'legitimate' if is_real_brand else 'IMPERSONATION DETECTED'})"
                            ),
                        }

            # Step 2: Fall back to comparing against all loaded anchors
            max_sim = 0.0
            best_brand = None

            for brand_domain, anchor_tensor in self.anchors.items():
                anchor_tensor = anchor_tensor.to(self.device).float()
                if embedding.dim() == anchor_tensor.dim():
                    sim = F.cosine_similarity(embedding, anchor_tensor).item()
                    if sim > max_sim:
                        max_sim = sim
                        best_brand = brand_domain

            matched = max_sim > self.SIMILARITY_THRESHOLD
            is_real = self._domain_matches_brand(target_domain, best_brand) if best_brand else False

            return {
                "visual_threat": matched and not is_real,
                "confidence": round(max_sim, 4),
                "matched_brand": best_brand,
                "brand_detected_from": "anchor_scan",
                "domain_is_legitimate": is_real,
                "message": "Visual similarity analysis completed.",
            }

        except Exception as e:
            logger.error(f"CNN inference error: {e}")
            return {
                "visual_threat": False,
                "confidence": 0.0,
                "matched_brand": None,
                "message": f"Exception: {e}",
            }

    # ── Utilities ────────────────────────────────────────────────────────

    def _domain_matches_brand(self, target_domain: str | None, brand_domain: str | None) -> bool:
        """Check if the scanned URL's domain legitimately belongs to the brand."""
        if not target_domain or not brand_domain:
            return False
        target = target_domain.lower().rstrip(".")
        brand = brand_domain.lower().rstrip(".")
        # e.g., target=paypal.com matches brand=paypal.com
        # e.g., target=www.paypal.com matches brand=paypal.com
        return target == brand or target.endswith(f".{brand}")

    def _load_disk_cache(self):
        """Load any previously cached dynamic anchors from disk."""
        if not self.cache_dir.exists():
            return
        loaded = 0
        for pt_file in self.cache_dir.glob("*.pt"):
            try:
                domain = pt_file.stem.replace("_", ".")
                if domain not in self.anchors:
                    emb = torch.load(pt_file, map_location=self.device, weights_only=True)
                    self.anchors[domain] = emb
                    loaded += 1
            except Exception:
                pass
        if loaded:
            logger.info(f"Loaded {loaded} cached dynamic anchors from disk.")

    @staticmethod
    def _safe_filename(domain: str) -> str:
        """Convert domain to safe filename (dots → underscores)."""
        return domain.replace(".", "_")
