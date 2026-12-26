// ---------------------------------------------------------------------------
// PhishGuard — Chrome Extension Background (Service Worker)
// ---------------------------------------------------------------------------

// Domain result cache: { [domain]: { data, timestamp } }
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return; // Only main frame
  if (!details.url.startsWith('http')) return;

  // Check if protection is enabled
  const prefs = await chrome.storage.local.get({ protectionEnabled: true, apiUrl: 'http://localhost:8000' });
  
  if (prefs.apiUrl.includes('ngrok-free.dev')) {
    prefs.apiUrl = 'http://localhost:8000';
    chrome.storage.local.set({ apiUrl: 'http://localhost:8000' });
  }

  if (!prefs.protectionEnabled) return;

  const apiUrl = prefs.apiUrl;

  // Domain caching — skip re-scan if same domain scanned within TTL
  let domain = '';
  try { domain = new URL(details.url).hostname; } catch {}

  if (domain) {
    const cacheKey = `cache_${domain}`;
    const cached = await chrome.storage.local.get(cacheKey);
    const entry = cached[cacheKey];
    if (entry && (Date.now() - entry.timestamp) < CACHE_TTL_MS) {
      // Use cached result
      const data = entry.data;
      await chrome.storage.session.set({ [details.tabId.toString()]: data });
      updateBadge(details.tabId, data.tier);
      if (data.tier === 'BLOCK' || data.tier === 'WARNING' || data.tier === 'SUSPICIOUS') {
        injectOverlay(details.tabId, data);
      }
      return;
    }
  }

  try {
    const response = await fetch(`${apiUrl}/api/check-url`, {
      method: 'POST',
      headers: { 
        'Content-Type': 'application/json',
        'ngrok-skip-browser-warning': 'true'
      },
      body: JSON.stringify({ url: details.url })
    });
    
    if (!response.ok) return;
    
    const data = await response.json();

    // Store in session storage keyed by tabId (as string for consistency with popup)
    await chrome.storage.session.set({ [details.tabId.toString()]: data });

    // Cache by domain
    if (domain) {
      const cacheKey = `cache_${domain}`;
      await chrome.storage.local.set({ [cacheKey]: { data, timestamp: Date.now() } });
    }

    // Update badge
    updateBadge(details.tabId, data.tier);

    // Inject overlay if tier is BLOCK, WARNING, or SUSPICIOUS
    if (data.tier === 'BLOCK' || data.tier === 'WARNING' || data.tier === 'SUSPICIOUS') {
      injectOverlay(details.tabId, data);
    }

    if (data.tier === 'BLOCK') {
      chrome.notifications.create('phishguard-alert-' + details.tabId, {
        type: 'basic',
        iconUrl: 'chrome://favicon/', // generic fallback
        title: 'PhishGuard Alert',
        message: `Blocked malicious URL: ${details.url}`,
        priority: 2
      });
    }

    if (data.sandbox_needed) {
      fetch(`${apiUrl}/api/sandbox-check`, {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'ngrok-skip-browser-warning': 'true'
        },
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
        await chrome.storage.session.set({ [details.tabId.toString()]: updated });

        // Update badge if escalated
        updateBadge(details.tabId, newTier);
        
        // If it escalated to BLOCK, inject the red overlay!
        if (newTier === 'BLOCK' && data.tier !== 'BLOCK') {
          injectOverlay(details.tabId, updated);
          
          chrome.notifications.create('phishguard-alert-' + details.tabId, {
            type: 'basic',
            iconUrl: 'chrome://favicon/',
            title: 'PhishGuard Sandbox Alert',
            message: `Sandbox detected hidden credential harvesting! Blocked URL: ${details.url}`,
            priority: 2
          });
        }
      }).catch(err => console.error("Sandbox check failed:", err));
    }
  } catch (error) {
    console.error("PhishGuard check failed:", error);
  }
});

// ---------------------------------------------------------------------------
// Badge color/text updates
// ---------------------------------------------------------------------------
function updateBadge(tabId, tier) {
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

    chrome.action.setBadgeText({ text, tabId });
    chrome.action.setBadgeBackgroundColor({ color, tabId });
  } catch (err) {
    console.error("Badge update failed:", err);
  }
}

// ---------------------------------------------------------------------------
// Content script overlay injection
// ---------------------------------------------------------------------------
function injectOverlay(tabId, data) {
  chrome.tabs.sendMessage(tabId, { type: 'PHISHGUARD_VERDICT', payload: data }).catch(() => {
    // Fallback if message passing fails
    chrome.scripting.executeScript({
      target: { tabId },
      func: (payload) => {
        window.postMessage({ type: 'PHISHGUARD_VERDICT', payload }, '*');
      },
      args: [data]
    }).catch(err => console.error("Script injection failed:", err));
  });
}

// ---------------------------------------------------------------------------
// Download report listener
// ---------------------------------------------------------------------------
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'DOWNLOAD_REPORT') {
    const filename = request.filename || `PhishGuard_Report_${Date.now()}.txt`;
    const dataUrl = 'data:text/plain;charset=utf-8;base64,' + request.base64;
    if (chrome.downloads && chrome.downloads.download) {
      chrome.downloads.download({
        url: dataUrl,
        filename: filename,
        saveAs: false
      }, (downloadId) => {
        if (chrome.runtime.lastError) {
          sendResponse({ success: false, error: chrome.runtime.lastError.message });
        } else {
          sendResponse({ success: true, downloadId });
        }
      });
      return true;
    }
    sendResponse({ success: false, error: 'chrome.downloads unavailable' });
  }
});
