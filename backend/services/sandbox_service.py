import asyncio
import base64
from urllib.parse import urlparse
import logging

try:
    from playwright.async_api import async_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

logger = logging.getLogger(__name__)

class SandboxService:
    def __init__(self):
        self._semaphore = asyncio.Semaphore(1)

    async def analyze(self, url: str, timeout: int = 30) -> dict:
        import time
        start_time = time.time()
        if not PLAYWRIGHT_AVAILABLE:
            logger.warning("Playwright not installed. Sandbox analysis disabled.")
            return {"error": "Sandbox dependencies unavailable.", "visual_threat": False, "sandbox_latency_ms": 0}
            
        async with self._semaphore:
            try:
                async with async_playwright() as p:
                    # 1. Launch browser with no-sandbox args, viewport 1280x720
                    browser = await p.chromium.launch(
                        headless=True,
                        args=["--no-sandbox", "--disable-setuid-sandbox"]
                    )
                    context = await browser.new_context(
                        viewport={'width': 1280, 'height': 720}
                    )
                    page = await context.new_page()

                    # 3. Collect data hooks
                    external_domains = set()
                    suspicious_dialogs = 0
                    console_errors = []
                    
                    # Network requests
                    page.on("request", lambda request: external_domains.add(urlparse(request.url).netloc))
                    
                    # Intercept dialogs
                    async def handle_dialog(dialog):
                        nonlocal suspicious_dialogs
                        if dialog.type in ['alert', 'confirm', 'prompt']:
                            suspicious_dialogs += 1
                        await dialog.dismiss()

                    page.on("dialog", handle_dialog)
                    
                    # Console errors
                    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == 'error' else None)

                    # 2. Navigate to URL with timeout (in ms)
                    try:
                        await page.goto(url, timeout=timeout * 1000, wait_until="networkidle")
                    except Exception as e:
                        # Continue analysis even if networkidle times out gracefully
                        logger.warning(f"Sandbox navigation partially failed/timed out: {e}")

                    # Collect final parsed data
                    final_url = page.url
                    redirected = urlparse(final_url).netloc != urlparse(url).netloc
                    title = await page.title()

                    # 5. Check for credential form fields
                    has_password_form = await page.locator("input[type=password]").count() > 0
                    
                    # Check hidden iframes pointing to different domains purely via JS evaluation
                    has_hidden_iframe = await page.evaluate('''() => {
                        return Array.from(document.querySelectorAll('iframe')).some(iframe => {
                            const isHidden = iframe.style.display === 'none' || iframe.style.visibility === 'hidden' || iframe.style.opacity === '0' || iframe.width === '0' || iframe.height === '0';
                            if (!isHidden) return false;
                            try {
                                const src = iframe.src;
                                if (!src) return false;
                                const srcUrl = new URL(src);
                                return srcUrl.hostname !== window.location.hostname;
                            } catch(e) {
                                return false;
                            }
                        });
                    }''')
                    
                    # 4. Take a screenshot (PNG bytes, base64 encode it)
                    screenshot_bytes = await page.screenshot(type='png')
                    screenshot_b64 = base64.b64encode(screenshot_bytes).decode('utf-8')

                    await browser.close()

                    # 6. Return standard dict
                    end_time = time.time()
                    sandbox_latency_ms = (end_time - start_time) * 1000
                    return {
                        "final_url": final_url,
                        "redirected": redirected,
                        "title": title,
                        "external_domains": list(external_domains),
                        "has_password_form": has_password_form,
                        "has_hidden_iframe": has_hidden_iframe,
                        "suspicious_dialogs": suspicious_dialogs,
                        "screenshot_b64": screenshot_b64,
                        "error": None,
                        "sandbox_latency_ms": sandbox_latency_ms
                    }
            except Exception as e:
                logger.error(f"Sandbox crash processing {url}: {e}")
                end_time = time.time()
                sandbox_latency_ms = (end_time - start_time) * 1000
                return {
                    "final_url": url,
                    "error": str(e),
                    "sandbox_latency_ms": sandbox_latency_ms
                }

sandbox_service = SandboxService()
