// ---------------------------------------------------------------------------
// PhishGuard — Firefox Extension Background Script (MV2)
// ---------------------------------------------------------------------------

const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

browser.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return; // Only main frame
  if (!details.url.startsWith('http')) return;

  // Check if protection is enabled
  const prefs = await browser.storage.local.get({ protectionEnabled: true, apiUrl: 'http://localhost:8000' });
  
  if (prefs.apiUrl.includes('ngrok-free.dev')) {
    prefs.apiUrl = 'http://localhost:8000';
    browser.storage.local.set({ apiUrl: 'http://localhost:8000' });
  }

  if (!prefs.protectionEnabled) return;

  const apiUrl = prefs.apiUrl;

  // Domain caching — skip re-scan within TTL
  let domain = '';
  try { domain = new URL(details.url).hostname; } catch {}

  if (domain) {
    const cacheKey = `cache_${domain}`;
    const cached = await browser.storage.local.get(cacheKey);
    const entry = cached[cacheKey];
    if (entry && (Date.now() - entry.timestamp) < CACHE_TTL_MS) {
      const data = entry.data;
      await browser.storage.local.set({ [details.tabId]: data });
      updateBadge(data.tier);
      if (data.tier === 'BLOCK' || data.tier === 'WARNING' || data.tier === 'SUSPICIOUS') {
        injectOverlay(details.tabId, data);
      }
      return;
    }
  }

  try {
    const response = await fetch(`${apiUrl}/api/check-url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: details.url })
    });
    
    if (!response.ok) return;
    
    const data = await response.json();

    // Store in local storage keyed by tabId for MV2
    await browser.storage.local.set({ [details.tabId]: data });

    // Cache by domain
    if (domain) {
      const cacheKey = `cache_${domain}`;
      await browser.storage.local.set({ [cacheKey]: { data, timestamp: Date.now() } });
    }

    // Update badge
    updateBadge(data.tier);

    // Inject overlay if tier is BLOCK, WARNING, or SUSPICIOUS
    if (data.tier === 'BLOCK' || data.tier === 'WARNING' || data.tier === 'SUSPICIOUS') {
      injectOverlay(details.tabId, data);
    }

    if (data.tier === 'BLOCK') {
      browser.notifications.create('phishguard-alert-' + details.tabId, {
        type: 'basic',
        title: 'PhishGuard Alert',
        message: `Blocked malicious URL: ${details.url}`
      });
    }

    if (data.sandbox_needed) {
      fetch(`${apiUrl}/api/sandbox-check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: details.url })
      }).then(res => res.json()).then(async sandboxData => {
        let newTier = data.tier;
        let newVerdict = data.verdict;
        
        if (!sandboxData.error) {
            const flagged = sandboxData.has_password_form || sandboxData.has_hidden_iframe || (sandboxData.suspicious_dialogs > 0);
            if (flagged) {
                newTier = 'BLOCK';
                newVerdict = 'Phishing';
            }
        }

        const updated = { ...data, tier: newTier, verdict: newVerdict, sandbox: sandboxData };
        await browser.storage.local.set({ [details.tabId]: updated });

        // Update badge if escalated
        updateBadge(newTier);
        
        // If it escalated to BLOCK, inject the red overlay!
        if (newTier === 'BLOCK' && data.tier !== 'BLOCK') {
          injectOverlay(details.tabId, updated);
          
          browser.notifications.create('phishguard-alert-' + details.tabId, {
            type: 'basic',
            title: 'PhishGuard Sandbox Alert',
            message: `Sandbox detected hidden credential harvesting! Blocked URL: ${details.url}`
          });
        }
      }).catch(err => console.error("Sandbox check failed:", err));
    }
  } catch (error) {
    console.error("PhishGuard check failed:", error);
  }
});

// ---------------------------------------------------------------------------
// Badge color/text updates (Firefox MV2 uses browserAction)
// ---------------------------------------------------------------------------
function updateBadge(tier) {
  try {
    let text = '';
    let color = '#22c55e';

    if (tier === 'BLOCK') {
      text = '!';
      color = '#ef4444';
    } else if (tier === 'WARNING') {
      text = '‼';
      color = '#ea580c';
    } else if (tier === 'SUSPICIOUS') {
      text = '?';
      color = '#f59e0b';
    } else {
      text = '✓';
      color = '#22c55e';
    }

    const actionApi = (typeof browser !== 'undefined' && (browser.action || browser.browserAction)) ||
                      (typeof chrome !== 'undefined' && chrome.action);
    if (actionApi) {
      actionApi.setBadgeText({ text });
      actionApi.setBadgeBackgroundColor({ color });
    }
  } catch (err) {
    console.error("Badge update failed:", err);
  }
}

// ---------------------------------------------------------------------------
// Content script overlay injection
// ---------------------------------------------------------------------------
function injectOverlay(tabId, data) {
  const browserObj = typeof browser !== 'undefined' ? browser : chrome;
  browserObj.tabs.sendMessage(tabId, { type: 'PHISHGUARD_VERDICT', payload: data }).catch(() => {
    // Fallback if message passing fails
    if (browserObj.scripting && browserObj.scripting.executeScript) {
      browserObj.scripting.executeScript({
        target: { tabId },
        func: (payload) => {
          window.postMessage({ type: 'PHISHGUARD_VERDICT', payload }, '*');
        },
        args: [data]
      }).catch(err => console.error("Script injection failed:", err));
    } else if (browserObj.tabs.executeScript) {
      const code = `window.postMessage({ type: 'PHISHGUARD_VERDICT', payload: ${JSON.stringify(data)} }, '*');`;
      browserObj.tabs.executeScript(tabId, { code }).catch(err => console.error("Script injection failed:", err));
    }
  });
}

// ---------------------------------------------------------------------------
// Download report listener for Firefox
// ---------------------------------------------------------------------------
const browserApi = typeof browser !== 'undefined' ? browser : (typeof chrome !== 'undefined' ? chrome : null);
if (browserApi && browserApi.runtime && browserApi.runtime.onMessage) {
  browserApi.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'DOWNLOAD_REPORT') {
      const filename = request.filename || `PhishGuard_Report_${Date.now()}.txt`;
      const dataUrl = 'data:text/plain;charset=utf-8;base64,' + request.base64;
      if (browserApi.downloads && browserApi.downloads.download) {
        browserApi.downloads.download({
          url: dataUrl,
          filename: filename,
          saveAs: false
        }).then((id) => {
          sendResponse({ success: true, downloadId: id });
        }).catch((err) => {
          sendResponse({ success: false, error: err.message });
        });
        return true;
      }
    }
  });
}
