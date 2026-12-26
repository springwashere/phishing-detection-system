# PhishGuard

Real-time phishing detection system across web browsers, email clients, and a FastAPI backend. It combines a lexical URL classifier (XGBoost + Random Forest), a fine-tuned DistilBERT email model, a domain-infrastructure Graph Neural Network, a MobileNetV3 visual brand checker, and a Playwright headless sandbox.

## Requirements

### Hardware
- **Minimum:** 4-core CPU, 8 GB RAM, ~2.5 GB free disk space (for PyTorch, Hugging Face weights, and Playwright Chromium).
- **Recommended:** 8+ core CPU, 16 GB RAM, ~5 GB disk space. A CUDA GPU speeds up DistilBERT training, though CPU inference works fine.

### Software
- **OS:** Windows 10/11 (tested on Windows 11) or Linux
- **Python:** 3.10+ (tested on Python 3.13.0)
- **Browser (for extension):** Chrome 116+, Edge 116+, or Firefox 109+
- **Optional (Outlook add-in):** Node.js 18+ (`npx`) and Microsoft Outlook
- **Optional (Gmail add-in):** Google Apps Script and `ngrok` (for HTTPS tunneling to localhost)
- **Optional (extra attachment checks):** Tesseract OCR (`pytesseract`), ZBar (`pyzbar`), UnRAR (`rarfile`), and `libmagic` (`python-magic`). The attachment analyzer skips these cleanly if they are not installed.

## Setup

### 1. Clone and create a virtual environment

```bash
git clone https://github.com/springwashere/phishing-detection-system.git
cd phishing-detection-system
```

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

> Note on Windows: if `python` points to the Microsoft Store stub, call your installed `python.exe` directly (for example `py -3.13` or `C:\Users\<user>\AppData\Local\Programs\Python\Python313\python.exe`).

### 2. Install dependencies

```bash
pip install -r requirements.txt
python -m playwright install chromium
```

## Training the Models (Replicating Results)

Trained weights (`ml/models/`), raw feeds (`ml/data/`), and the local SQLite database (`data/*.db*`) are gitignored because of file sizes (the fine-tuned DistilBERT weights alone are ~268 MB). Run the scripts below from the project root to build everything locally.

### 1. URL Classifier (XGBoost + Random Forest)

Download live feeds (Tranco Top 1M, OpenPhish, Phishing.Database) and train the ensemble:

```bash
python train_url_model.py
```

If you are offline or want a quick run using synthetic URLs instead:

```bash
python train_url_model.py --synthetic --samples 20000
```

You can also run the full training + evaluation report pipeline with:

```bash
python train_and_evaluate.py
```

And inspect metrics and SHAP feature importance plots (`ml/models/confusion_matrix.png`, `ml/models/shap_summary.png`) with:

```bash
python -m ml.evaluate --metrics --shap
```

Recorded baseline metrics from `train_url_model.py` (8,000 train / 2,000 test):
- Test Accuracy: `0.972`
- F1 Score: `0.9716`
- ROC-AUC: `0.9959`

Artifacts written to `ml/models/` and `ml/data/`: `url_model.joblib`, `url_scaler.joblib`, `url_model_metadata.joblib`, `url_dataset.csv`, and `tranco_top1m.csv` (used to populate the in-memory Bloom filter on startup).

### 2. Email Classifier (DistilBERT)

Fine-tune `distilbert-base-uncased` on the Hugging Face phishing email dataset (with automatic corpus fallback):

```bash
python ml/train_email_model.py
```

For a faster synthetic pipeline run:

```bash
python ml/train_email_model.py --synthetic
```

Recorded validation metrics after 3 epochs (16,000 train / 4,000 validation samples, `lr=2e-5`, `batch_size=16`):
- Validation Accuracy: `1.0`
- Validation F1: `1.0`
- Validation Loss: `0.0001`

This writes the fine-tuned model to `ml/models/email_distilbert/` and logs to `ml/models/email_training_log.json`.

### 3. Domain Graph Neural Network (GNN)

Builds the domain-IP graph from `ml/data/url_dataset.csv` and trains a 2-layer `GCNConv` model (151 epochs):

```bash
python -m ml.train_gnn_graph
```

Outputs `ml/data/domain_graph.pt` and `ml/models/gnn_domain_model.pt`.

### 4. Visual CNN Brand Anchors (MobileNetV3)

Generate normalized MobileNetV3-Small embeddings from the 32 brand logos in `ml/logos/`:

```bash
python -m ml.build_cnn_anchors
```

If you want to re-fetch the brand logos first, run `python ml/download_logos.py`. This writes `ml/models/cnn_anchors.pt`.

> On first backend startup, `AdversarialDetector` will also download `sentence-transformers/all-MiniLM-L6-v2` from Hugging Face into your local cache if it is not already cached.

## Running the Project

### 1. Start the FastAPI backend

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Check `http://127.0.0.1:8000/api/health` to confirm all models loaded, or browse the Swagger docs at `http://127.0.0.1:8000/docs`.

### 2. Start the dashboard

In a second terminal:

```bash
python -m http.server 5173 --directory dashboard
```

Open `http://localhost:5173` in your browser. It connects to `http://localhost:8000` by default (you can override this in `localStorage` under `phishguard_api`).

### 3. Load a browser extension

With the backend running on port `8000`:

- **Chrome:** Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select `extension/chrome/`.
- **Edge:** Open `edge://extensions/`, enable **Developer mode**, click **Load unpacked**, and select `extension/edge/`.
- **Firefox:** Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on...**, and select `extension/firefox/manifest.json`.

To package `.zip` bundles into `extension/dist/`, run `python extension/build.py`.

### 4. Email integrations (optional)

- **Outlook add-in:**
  1. Generate local HTTPS dev certs once: `npx office-addin-dev-certs install`
  2. With the FastAPI backend running on port `8000`, run `email-integration/outlook/start-outlook-addin.bat` (serves the taskpane over `https://localhost:3000` and proxies `/api/*` to `http://127.0.0.1:8000`).
  3. Sideload `email-integration/outlook/manifest.xml` in Outlook.
- **Gmail add-on:**
  1. Tunnel port `8000` over HTTPS (e.g. `ngrok http 8000`).
  2. Create a project at `script.google.com` using `email-integration/gmail/Code.gs`, `CardUI.gs`, and `appsscript.json`.
  3. Set the Script Property `PHISHGUARD_API_URL` to your HTTPS URL and deploy as a test add-on.

## Running Tests

With the backend running on `http://localhost:8000`:

```bash
# End-to-end API checks (health, safe/phishing URLs, email, attachment, lists)
python test_demo.py

# Playwright sandbox + MobileNetV3 visual check demo
python demo_m4.py
```

Offline checks (no server needed):

```bash
python test_real_urls.py
python test_ml.py
python test_sandbox_latency.py
```

## Project Layout

```text
├── backend/                 FastAPI app, routers, SQLite WAL layer, and ML orchestration
├── ml/                      Feature extraction, URL/Email/GNN/CNN/Attachment/Adversarial modules + logos
├── dashboard/               Static monitoring UI (HTML/CSS/JS + Chart.js)
├── extension/               Chrome, Edge, and Firefox Manifest V3 extensions + build.py
├── email-integration/       Gmail Apps Script add-on and Outlook Office.js add-in
├── train_url_model.py       URL ensemble training script
├── train_and_evaluate.py    Full URL training + report pipeline
├── test_demo.py             API end-to-end test suite
├── test_real_urls.py        Direct ML inference test
├── test_ml.py               Quick Bloom filter + URL model check
├── demo_m4.py               Sandbox and visual CNN test script
└── requirements.txt         Pinned Python dependencies
```

## Notes and Troubleshooting

- **IP addresses vs `localhost`:** `127.0.0.1` triggers the IP-address lexical feature in the URL classifier, so the extension may flag `http://127.0.0.1:5173` as suspicious/warning. Use `http://localhost:5173` for the dashboard, or whitelist your local address via `/api/whitelist`.
- **SQLite database:** Created automatically on first startup at `data/phishguard.db`.
- **Playwright errors:** Make sure `python -m playwright install chromium` succeeded; otherwise `/api/sandbox-check` and `/api/visual-check` will fall back with an unavailable error.
