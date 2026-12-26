document.addEventListener('DOMContentLoaded', async () => {
  const loading = document.getElementById('loading');
  const resultPanel = document.getElementById('result');
  const apiUrlInput = document.getElementById('api-url');
  const offlineBanner = document.getElementById('offline-banner');
  const disabledBanner = document.getElementById('disabled-banner');

  // -----------------------------------------------------------------------
  // Settings toggle
  // -----------------------------------------------------------------------
  document.getElementById('settings-toggle').addEventListener('click', () => {
    document.getElementById('settings-panel').classList.toggle('hidden');
  });

  // Load and save API URL
  const storageLocal = await chrome.storage.local.get({
    apiUrl: 'http://localhost:8000',
    protectionEnabled: true,
    scanHistory: []
  });

  if (storageLocal.apiUrl.includes('ngrok-free.dev')) {
    storageLocal.apiUrl = 'http://localhost:8000';
    chrome.storage.local.set({ apiUrl: 'http://localhost:8000' });
  }

  apiUrlInput.value = storageLocal.apiUrl;
  const API_URL = storageLocal.apiUrl;

  document.getElementById('save-settings').addEventListener('click', () => {
    chrome.storage.local.set({ apiUrl: apiUrlInput.value }, () => {
      document.getElementById('settings-panel').classList.add('hidden');
    });
  });

  // -----------------------------------------------------------------------
  // Protection toggle
  // -----------------------------------------------------------------------
  const protectionCheckbox = document.getElementById('protection-enabled');
  protectionCheckbox.checked = storageLocal.protectionEnabled;

  // Show disabled banner if protection is off
  if (!storageLocal.protectionEnabled) {
    disabledBanner.classList.remove('hidden');
  }

  protectionCheckbox.addEventListener('change', () => {
    const enabled = protectionCheckbox.checked;
    chrome.storage.local.set({ protectionEnabled: enabled });
    if (enabled) {
      disabledBanner.classList.add('hidden');
    } else {
      disabledBanner.classList.remove('hidden');
    }
  });

  // -----------------------------------------------------------------------
  // Check if API is reachable (offline fallback)
  // -----------------------------------------------------------------------
  let apiReachable = true;
  try {
    const healthCheck = await fetch(`${API_URL}/api/health`, { 
      method: 'GET',
      headers: {
        'ngrok-skip-browser-warning': 'true'
      }
    });
    if (!healthCheck.ok) throw new Error('unhealthy');
  } catch {
    apiReachable = false;
    offlineBanner.classList.remove('hidden');
  }

  // -----------------------------------------------------------------------
  // Recent scan history (last 3 verdict dots)
  // -----------------------------------------------------------------------
  function renderHistory(history) {
    if (!history || history.length === 0) return;
    const section = document.getElementById('history-section');
    const dotsContainer = document.getElementById('history-dots');
    section.classList.remove('hidden');
    dotsContainer.innerHTML = '';

    // Show last 3 entries
    const recent = history.slice(-3);
    recent.forEach(entry => {
      const dot = document.createElement('div');
      dot.className = 'history-dot';
      const dotColor = entry.tier === 'BLOCK' ? 'dot-block'
        : entry.tier === 'WARNING' ? 'dot-warning'
        : entry.tier === 'SUSPICIOUS' ? 'dot-suspicious'
        : 'dot-safe';
      
      // Extract domain from URL for display
      let domain = entry.url;
      try { domain = new URL(entry.url).hostname; } catch {}
      
      dot.innerHTML = `<span class="dot-indicator ${dotColor}"></span><span>${domain}</span>`;
      dot.title = `${entry.url} — ${entry.tier}`;
      dotsContainer.appendChild(dot);
    });
  }
  renderHistory(storageLocal.scanHistory);

  // Save scan to history
  function addToHistory(url, tier) {
    chrome.storage.local.get({ scanHistory: [] }, (data) => {
      const history = data.scanHistory;
      history.push({ url, tier, time: Date.now() });
      // Keep only last 10
      const trimmed = history.slice(-10);
      chrome.storage.local.set({ scanHistory: trimmed });
      renderHistory(trimmed);
    });
  }

  // -----------------------------------------------------------------------
  // Get current active tab and scan
  // -----------------------------------------------------------------------
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let currentUrl = tab?.url || '';

  // -----------------------------------------------------------------------
  // Register ALL event listeners FIRST (before any early returns)
  // so buttons always work regardless of scan result
  // -----------------------------------------------------------------------

  // Manual URL scan
  document.getElementById('manual-scan-btn').addEventListener('click', async () => {
    const urlInput = document.getElementById('manual-url');
    let urlToScan = urlInput.value.trim();
    if (!urlToScan) return;
    if (!urlToScan.startsWith('http')) urlToScan = 'https://' + urlToScan;

    loading.classList.remove('hidden');
    resultPanel.classList.add('hidden');
    currentUrl = urlToScan;

    try {
      const response = await fetch(`${API_URL}/api/check-url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: urlToScan })
      });
      if (response.ok) {
        const data = await response.json();
        renderResult(data);
        addToHistory(urlToScan, data.tier);
        let scanDomain = '';
        try { scanDomain = new URL(urlToScan).hostname; } catch {}
        cacheResult(scanDomain, data);
      } else {
        throw new Error('API error');
      }
    } catch {
      showError('Manual scan failed');
    }
  });

  // Allow Enter key to trigger manual scan
  document.getElementById('manual-url').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') document.getElementById('manual-scan-btn').click();
  });

  // "Explain Why" button
  document.getElementById('explain-btn').addEventListener('click', async () => {
    const btn = document.getElementById('explain-btn');
    const panel = document.getElementById('explain-panel');
    const content = document.getElementById('explain-content');

    if (!panel.classList.contains('hidden')) {
      panel.classList.add('hidden');
      return;
    }

    btn.disabled = true;
    btn.innerText = '⏳ Loading...';
    content.innerHTML = '<div class="explain-item">Fetching explanation…</div>';
    panel.classList.remove('hidden');

    let data = null;
    try {
      const response = await fetch(`${API_URL}/api/explain-url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: currentUrl })
      });
      data = await response.json();

      let html = '';
      if (data.explanation && data.explanation.length > 0) {
        data.explanation.forEach(reason => {
          html += `<div class="explain-item">• ${reason}</div>`;
        });
      }
      if (data.top_features && Object.keys(data.top_features).length > 0) {
        html += '<div style="margin-top:8px;font-weight:600;color:var(--text);">Top Features</div>';
        for (const [key, val] of Object.entries(data.top_features)) {
          html += `<div class="feature-item"><span>${key}</span><span>${typeof val === 'number' ? val.toFixed(3) : val}</span></div>`;
        }
      }
            if (data.execution_trace && data.execution_trace.length > 0) {
        html += '<div style="margin-top:12px;font-weight:600;color:var(--text);border-bottom:1px solid #334155;padding-bottom:4px;margin-bottom:8px;">Scan Journey</div>';
        html += '<div class="scan-journey" style="background:#1e293b;padding:8px;border-radius:6px;border:1px solid #334155;">';
        data.execution_trace.forEach((step, idx) => {
          html += `
            <div class="journey-step" style="display:flex;margin-bottom:8px;font-size:12px;border-bottom:1px dashed #334155;padding-bottom:6px;">
              <div style="flex:0 0 20px;color:var(--safe);font-weight:bold;">${idx+1}.</div>
              <div style="flex:1;">
                <div style="color:var(--text);font-weight:600;">${step.model} <span style="color:var(--text-muted);font-weight:normal;font-size:10px;">(${step.time_ms}ms)</span></div>
                <div style="color:#94a3b8;margin-top:2px;">${step.result}</div>
              </div>
            </div>`;
        });
        html += '</div>';
        
      }
      
      // Always include Download Threat Report button in the explanation panel
      html += `<button id="dl-report-btn" class="secondary-btn" style="margin-top:12px;width:100%;cursor:pointer;">📄 Download Threat Report</button>`;
      
      if (data.note) {
        html += `<div class="explain-item" style="margin-top:8px;font-style:italic;">${data.note}</div>`;
      }
      content.innerHTML = html || '<div class="explain-item">No explanation available.</div>';
    } catch (err) {
      content.innerHTML = `<div class="explain-item" style="color:var(--danger)">Failed to load: ${err.message}</div>`;
    }

    btn.disabled = false;
    btn.innerText = '💡 Explain Why';
    
    const dlBtn = document.getElementById('dl-report-btn');
    if (dlBtn) {
      dlBtn.addEventListener('click', (e) => {
        e.preventDefault();
        try {
          const timestamp = new Date().toISOString();
          const traceLines = (Array.isArray(data.execution_trace) && data.execution_trace.length > 0)
            ? data.execution_trace.map((s, i) => `${i + 1}. ${s.model || 'Module'} [${s.time_ms || 0}ms] -> ${s.result || ''}`).join('\n')
            : 'No execution trace recorded.';

          const featureLines = (data.top_features && Object.keys(data.top_features).length > 0)
            ? Object.entries(data.top_features).map(([k, v]) => `- ${k}: ${typeof v === 'number' ? v.toFixed(3) : v}`).join('\n')
            : 'None';

          const explanationLines = (Array.isArray(data.explanation) && data.explanation.length > 0)
            ? data.explanation.map(exp => `- ${exp}`).join('\n')
            : (data.note ? `- ${data.note}` : 'No explanation details.');

          const reportContent = `==========================================================\n` +
            `         PHISHGUARD THREAT INTELLIGENCE REPORT            \n` +
            `==========================================================\n\n` +
            `Timestamp:   ${timestamp}\n` +
            `Target URL:  ${currentUrl || 'Unknown'}\n` +
            `Verdict:     ${data.verdict || 'Flagged'}\n` +
            `Confidence:  ${data.confidence ? (data.confidence * 100).toFixed(1) + '%' : 'N/A'}\n\n` +
            `----------------------------------------------------------\n` +
            `ANALYSIS EXPLANATION:\n` +
            `----------------------------------------------------------\n` +
            `${explanationLines}\n\n` +
            `----------------------------------------------------------\n` +
            `KEY DETECTED FEATURES:\n` +
            `----------------------------------------------------------\n` +
            `${featureLines}\n\n` +
            `----------------------------------------------------------\n` +
            `SCAN JOURNEY & MODEL TRACE:\n` +
            `----------------------------------------------------------\n` +
            `${traceLines}\n\n` +
            `==========================================================\n` +
            `Generated by PhishGuard AI Security Extension\n` +
            `==========================================================\n`;

          const filename = `PhishGuard_Report_${Date.now()}.txt`;

          // Method 1: Standard DOM Blob download
          const blob = new Blob([reportContent], { type: 'text/plain;charset=utf-8' });
          const blobUrl = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = blobUrl;
          link.download = filename;
          link.style.display = 'none';
          document.body.appendChild(link);
          link.click();
          setTimeout(() => {
            if (document.body.contains(link)) document.body.removeChild(link);
            URL.revokeObjectURL(blobUrl);
          }, 30000);

          // Method 2: chrome.downloads API (saveAs: false writes directly to Downloads folder)
          try {
            if (typeof chrome !== 'undefined' && chrome.downloads && chrome.downloads.download) {
              const b64 = btoa(unescape(encodeURIComponent(reportContent)));
              const dataUrl = 'data:text/plain;charset=utf-8;base64,' + b64;
              chrome.downloads.download({
                url: dataUrl,
                filename: filename,
                saveAs: false
              }, () => {
                if (chrome.runtime.lastError) {
                  console.debug("chrome.downloads handled by DOM fallback:", chrome.runtime.lastError.message);
                }
              });
            }
          } catch (dlErr) {
            console.debug("chrome.downloads attempt:", dlErr);
          }

          // Visual feedback on button
          const originalText = dlBtn.innerText;
          dlBtn.innerText = '✅ Report Downloaded!';
          dlBtn.style.backgroundColor = '#16a34a';
          dlBtn.style.color = '#ffffff';
          setTimeout(() => {
            dlBtn.innerText = originalText;
            dlBtn.style.backgroundColor = '';
            dlBtn.style.color = '';
          }, 2500);

        } catch (err) {
          console.error("Report generation failed:", err);
          alert("Could not generate report: " + err.message);
        }
      });
    }
  });

  // File scan / attachment upload
  document.getElementById('file-upload-input').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const resultDiv = document.getElementById('file-scan-result');
    resultDiv.classList.remove('hidden');
    resultDiv.innerText = `Scanning ${file.name}…`;

    try {
      const formData = new FormData();
      formData.append('file', file);

      const response = await fetch(`${API_URL}/api/check-attachment`, {
        method: 'POST',
        body: formData
      });

      if (!response.ok) throw new Error(`API error: ${response.status}`);
      const data = await response.json();

      let html = `<strong>${data.file_name}</strong> — `;
      if (data.verdict === 'Malicious') {
        html += `<span style="color:var(--danger)">${data.verdict}</span>`;
      } else if (data.verdict === 'Suspicious') {
        html += `<span style="color:var(--warn)">${data.verdict}</span>`;
      } else {
        html += `<span style="color:var(--safe)">${data.verdict}</span>`;
      }
      html += ` (${(data.confidence * 100).toFixed(1)}%)`;
      if (data.macro_detected) html += '<br>⚠️ Macro detected';
      if (data.extracted_urls && data.extracted_urls.length > 0) {
        html += `<br>🔗 ${data.extracted_urls.length} URL(s) extracted`;
      }
      resultDiv.innerHTML = html;
    } catch (err) {
      resultDiv.innerHTML = `<span style="color:var(--danger)">Scan failed: ${err.message}</span>`;
    }
    // Reset file input so same file can be re-selected
    e.target.value = '';
  });

  // Report false positive
  document.getElementById('report-btn').addEventListener('click', async () => {
    const btn = document.getElementById('report-btn');
    btn.innerText = 'Reporting...';
    btn.disabled = true;

    try {
      const storage = await chrome.storage.local.get({ apiUrl: 'http://localhost:8000' });
      await fetch(`${storage.apiUrl}/api/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: currentUrl, type: 'false_positive' })
      });
      btn.innerText = 'Reported! Thank you.';
    } catch (err) {
      btn.innerText = 'Failed to report';
    }
    setTimeout(() => {
      btn.innerText = 'Report False Positive';
      btn.disabled = false;
    }, 3000);
  });

  // -----------------------------------------------------------------------
  // Now handle non-scannable tabs (early exit AFTER listeners are bound)
  // -----------------------------------------------------------------------
  if (!tab || (!currentUrl.startsWith('http') && !currentUrl.startsWith('https'))) {
    loading.classList.add('hidden');
    resultPanel.classList.remove('hidden');
    document.getElementById('verdictValue').innerText = 'Not Scannable';
    document.getElementById('verdictValue').style.color = 'var(--text-muted)';
    document.getElementById('tier-badge').innerText = 'IGNORE';
    document.getElementById('tier-badge').className = 'badge ignore';
    document.getElementById('confidence-pct').innerText = '0%';
    document.getElementById('confidence-fill').style.width = '0%';
    document.getElementById('confidence-fill').style.background = '#334155';
    return;
  }

  // -----------------------------------------------------------------------
  // Domain caching — skip re-scan if same domain scanned within 5-min TTL
  // -----------------------------------------------------------------------
  let domain = '';
  try { domain = new URL(currentUrl).hostname; } catch {}

  const cacheKey = `cache_${domain}`;
  const cached = await chrome.storage.local.get(cacheKey);
  const cachedEntry = cached[cacheKey];

  if (cachedEntry && (Date.now() - cachedEntry.timestamp) < 5 * 60 * 1000) {
    if (cachedEntry.data && cachedEntry.data.tier !== 'ERROR') {
      // Use cached result
      renderResult(cachedEntry.data);
      return;
    }
  }

  // Poll session storage for results from background.js
  // background.js stores tabId as string key
  let retries = 0;
  const MAX_RETRIES = 8;
  const RETRY_INTERVAL = 300; // ms

  const checkResult = async () => {
    const tabKey = tab.id.toString();
    try {
      const data = await chrome.storage.session.get(tabKey);
      const result = data[tabKey];

      if (result && result.tier !== 'ERROR') {
        cacheResult(domain, result);
        renderResult(result);
        addToHistory(currentUrl, result.tier);
        return;
      }
    } catch (e) {
      console.warn('Session storage read failed:', e);
    }

    retries++;
    if (retries < MAX_RETRIES) {
      setTimeout(checkResult, RETRY_INTERVAL);
    } else {
      // Fallback: actively scan the URL ourselves
      if (!apiReachable) {
        showError('API unreachable');
        return;
      }
      try {
        const response = await fetch(`${API_URL}/api/check-url`, {
          method: 'POST',
          headers: { 
            'Content-Type': 'application/json',
            'ngrok-skip-browser-warning': 'true'
          },
          body: JSON.stringify({ url: currentUrl })
        });
        if (response.ok) {
          const freshData = await response.json();
          cacheResult(domain, freshData);
          renderResult(freshData);
          addToHistory(currentUrl, freshData.tier);
        } else {
          throw new Error('API failed');
        }
      } catch (err) {
        showError('Scan Failed / Timeout');
      }
    }
  };

  checkResult();

  // (event listeners already registered above)

});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function cacheResult(domain, data) {
  if (!domain) return;
  const cacheKey = `cache_${domain}`;
  chrome.storage.local.set({ [cacheKey]: { data, timestamp: Date.now() } });
}

function showError(msg) {
  document.getElementById('loading').classList.add('hidden');
  document.getElementById('result').classList.remove('hidden');
  document.getElementById('verdictValue').innerText = msg;
  document.getElementById('verdictValue').style.color = 'var(--warn)';
}

function renderResult(data) {
  document.getElementById('loading').classList.add('hidden');
  const panel = document.getElementById('result');
  panel.classList.remove('hidden');

  const verdictValue = document.getElementById('verdictValue');
  const badge = document.getElementById('tier-badge');
  const fill = document.getElementById('confidence-fill');
  
  const pct = (data.confidence * 100).toFixed(1);
  document.getElementById('confidence-pct').innerText = `${pct}%`;
  fill.style.width = `${pct}%`;

  badge.innerText = data.tier;
  badge.className = `badge ${data.tier.toLowerCase()}`;

  if (data.tier === 'BLOCK') {
    verdictValue.innerText = 'Threat Detected';
    verdictValue.style.color = 'var(--danger)';
    fill.style.background = 'var(--danger)';
  } else if (data.tier === 'WARNING') {
    verdictValue.innerText = 'Likely Threat';
    verdictValue.style.color = 'var(--warn)';
    fill.style.background = 'var(--warn)';
  } else if (data.tier === 'SUSPICIOUS') {
    verdictValue.innerText = 'Suspicious Site';
    verdictValue.style.color = 'var(--sus)';
    fill.style.background = 'var(--sus)';
  } else if (data.tier === 'ERROR') {
    verdictValue.innerText = 'Analysis Failed';
    verdictValue.style.color = 'var(--text-muted)';
    fill.style.background = '#334155';
    badge.innerText = 'ERROR';
  } else {
    verdictValue.innerText = 'Status: Safe';
    verdictValue.style.color = 'var(--safe)';
    fill.style.background = 'var(--safe)';
    badge.innerText = 'SAFE';
  }

  // Update extension badge icon/text
  try {
    chrome.action.setBadgeText({ text: data.tier === 'SAFE' ? '✓' : data.tier.substring(0, 1) });
    const badgeBg = data.tier === 'BLOCK' ? '#ef4444'
      : data.tier === 'WARNING' ? '#ea580c'
      : data.tier === 'SUSPICIOUS' ? '#f59e0b'
      : '#22c55e';
    chrome.action.setBadgeBackgroundColor({ color: badgeBg });
  } catch {}
}
