"""
Build CNN brand anchor embeddings from local logo images.

Usage:
    python -m ml.build_cnn_anchors

Reads brand logos from ml/logos/ and generates normalized MobileNetV3
feature embeddings, saved to ml/models/cnn_anchors.pt.
"""

import torch
import torchvision.models as models
import torchvision.transforms as transforms
import torch.nn.functional as F
import logging
from PIL import Image
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("build_cnn_anchors")

def main():
    base_dir = Path(__file__).resolve().parent
    model_dir = base_dir / "models"
    model_dir.mkdir(parents=True, exist_ok=True)
    out_path = model_dir / "cnn_anchors.pt"
    logo_dir = base_dir / "logos"

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    logger.info(f"Loading MobileNetV3 feature extractor on {device}...")

    model = models.mobilenet_v3_small(weights=models.MobileNet_V3_Small_Weights.DEFAULT)
    model.classifier = torch.nn.Identity()
    model.eval()
    model.to(device)

    preprocess = transforms.Compose([
        transforms.Resize(256),
        transforms.CenterCrop(224),
        transforms.ToTensor(),
        transforms.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
    ])

    # ALL brands matching BRAND_DOMAINS in cnn_classifier.py
    brands = [
        "PayPal", "Microsoft", "Apple", "Google", "Amazon", "Netflix",
        "Facebook", "Instagram", "Chase", "WellsFargo", "BankOfAmerica",
        "CitiBank", "USPS", "DHL", "FedEx", "UPS", "Dropbox", "LinkedIn",
        "Twitter", "Yahoo", "Outlook", "Office365", "Adobe", "DocuSign",
        "Slack", "Zoom", "Spotify", "eBay", "Walmart", "Target",
        "Coinbase", "Binance",
    ]

    anchors = {}
    for brand in brands:
        try:
            logo_path = None
            for ext in [".png", ".ico", ".jpg", ".jpeg"]:
                candidate = logo_dir / f"{brand}{ext}"
                if candidate.exists():
                    logo_path = candidate
                    break

            if logo_path is None:
                logger.error(f"  MISSING {brand}: no logo file found in {logo_dir}")
                continue

            logger.info(f"Generating anchor embedding for: {brand} (from {logo_path.name})")
            img = Image.open(logo_path).convert("RGB")

            tensor = preprocess(img).unsqueeze(0).to(device)
            with torch.no_grad():
                embedding = model(tensor)
                embedding = F.normalize(embedding, p=2, dim=1)

            anchors[brand] = embedding.cpu()
            logger.info(f"  OK — {brand} embedding shape: {embedding.shape}")
        except Exception as e:
            logger.error(f"  FAILED {brand}: {e}")

    if anchors:
        torch.save(anchors, out_path)
        logger.info(f"Saved {len(anchors)} brand anchors to {out_path}")
    else:
        logger.error("No anchors generated!")

if __name__ == "__main__":
    main()
