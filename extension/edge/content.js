// ---------------------------------------------------------------------------
// PhishGuard — Chrome Content Script
// ---------------------------------------------------------------------------

// Listen for message from executeScript in background.js
window.addEventListener('message', (event) => {
  if (event.source !== window || !event.data || event.data.type !== 'PHISHGUARD_VERDICT') {
    return;
  }
  
  showOverlay(event.data.payload);
});

// Also listen for direct messages from background script
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'PHISHGUARD_VERDICT') {
      showOverlay(message.payload);
    }
  });
} else if (typeof browser !== 'undefined' && browser.runtime && browser.runtime.onMessage) {
  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'PHISHGUARD_VERDICT') {
      showOverlay(message.payload);
    }
  });
}

// ---------------------------------------------------------------------------
// Warning/Block overlay
// ---------------------------------------------------------------------------
function showOverlay(payload) {
  const existing = document.getElementById('phishguard-container');
  if (existing) existing.remove();

  const container = document.createElement('div');
  container.id = 'phishguard-container';
  container.style.cssText = 'position: fixed; inset: 0; z-index: 2147483647; pointer-events: none; width: 100vw; height: 100vh; overflow: hidden;';
  
  const shadow = container.attachShadow({ mode: 'closed' });
  
  if (payload.tier === 'BLOCK') {
    const overlay = document.createElement('div');
    overlay.style.cssText = `
      position: absolute; top: 0; left: 0; width: 100%; height: 100%;
      background: rgba(220, 38, 38, 0.95); backdrop-filter: blur(8px);
      display: flex; flex-direction: column; align-items: center; justify-content: center;
      color: white; font-family: system-ui, sans-serif; text-align: center; padding: 20px;
      pointer-events: auto;
    `;
    
    overlay.innerHTML = `
      <div style="font-size: 64px; margin-bottom: 20px;">🛡️</div>
      <h1 style="font-size: 32px; font-weight: bold; margin-bottom: 10px;">Phishing Threat Blocked</h1>
      <p style="font-size: 18px; margin-bottom: 20px; opacity: 0.9;">PhishGuard has prevented access to this dangerous page.</p>
      <div style="background: rgba(0,0,0,0.3); padding: 15px; border-radius: 8px; margin-bottom: 30px; word-break: break-all; max-width: 600px;">
        ${payload.url}
      </div>
      <div style="margin-bottom: 30px; font-weight: bold;">
        Confidence: ${(payload.confidence * 100).toFixed(1)}%
      </div>
      <div style="display: flex; gap: 15px;">
        <button id="pg-back" style="background: white; color: #dc2626; border: none; padding: 12px 24px; border-radius: 6px; font-weight: bold; cursor: pointer; font-size: 16px;">Go Back to Safety</button>
        <button id="pg-proceed" style="background: transparent; color: white; border: 1px solid white; padding: 12px 24px; border-radius: 6px; cursor: pointer; font-size: 16px;">Proceed Anyway</button>
      </div>
    `;
    
    overlay.querySelector('#pg-back').addEventListener('click', () => { window.history.back(); window.close(); });
    overlay.querySelector('#pg-proceed').addEventListener('click', () => { container.remove(); });
    shadow.appendChild(overlay);
    
  } else if (payload.tier === 'WARNING') {
    const banner = document.createElement('div');
    banner.style.cssText = `
      position: absolute; top: 0; left: 0; width: 100%;
      background: #f59e0b; color: white; font-family: system-ui, sans-serif;
      padding: 15px 20px; display: flex; align-items: center; justify-content: space-between;
      box-shadow: 0 4px 6px rgba(0,0,0,0.1); pointer-events: auto; box-sizing: border-box;
    `;
    banner.innerHTML = `
      <div style="display: flex; align-items: center; gap: 10px;">
        <span style="font-size: 24px;">⚠️</span>
        <div>
          <strong style="font-size: 16px;">Likely Phishing (${(payload.confidence * 100).toFixed(1)}% Confidence)</strong>
          <div style="font-size: 14px; opacity: 0.9;">Exercise extreme caution on this page.</div>
        </div>
      </div>
      <button id="pg-dismiss-warning" style="background: transparent; border: none; color: white; cursor: pointer; font-size: 24px; padding: 0 10px;">&times;</button>
    `;
    banner.querySelector('#pg-dismiss-warning').addEventListener('click', () => container.remove());
    shadow.appendChild(banner);
    
  } else if (payload.tier === 'SUSPICIOUS') {
    const bar = document.createElement('div');
    bar.style.cssText = `
      position: absolute; bottom: 0; left: 0; width: 100%;
      background: #ea580c; color: white; font-family: system-ui, sans-serif;
      padding: 8px 15px; text-align: center; font-size: 14px;
      box-shadow: 0 -2px 10px rgba(0,0,0,0.1); transition: opacity 0.5s;
    `;
    bar.innerText = `Suspicious Site Detected (${(payload.confidence * 100).toFixed(1)}% Confidence)`;
    shadow.appendChild(bar);
    
    setTimeout(() => {
      bar.style.opacity = '0';
      setTimeout(() => container.remove(), 500);
    }, 8000);
  }
  
  if (shadow.childNodes.length > 0) {
    document.documentElement.appendChild(container);
  }
}
