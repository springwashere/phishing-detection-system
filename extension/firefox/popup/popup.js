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

  // Load saved settings
  const storageLocal = await browser.storage.local.get({
    apiUrl: 'http://localhost:8000',
    protectionEnabled: true,
    scanHistory: []
  });

  if (storageLocal.apiUrl.includes('ngrok-free.dev')) {
    storageLocal.apiUrl = 'http://localhost:8000';
    browser.storage.local.set({ apiUrl: 'http://localhost:8000' });
  }

  apiUrlInput.value = storageLocal.apiUrl;
  const API_URL = storageLocal.apiUrl;

  document.getElementById('save-settings').addEventListener('click', () => {
    browser.storage.local.set({ apiUrl: apiUrlInput.value }).then(() => {
      document.getElementById('settings-panel').classList.add('hidden');
    });
  });

  // -----------------------------------------------------------------------
  // Protection toggle
  // -----------------------------------------------------------------------
  const protectionCheckbox = document.getElementById('protection-enabled');
  protectionCheckbox.checked = storageLocal.protectionEnabled;

  if (!storageLocal.protectionEnabled) {
    disabledBanner.classList.remove('hidden');
  }

  protectionCheckbox.addEventListener('change', () => {
    const enabled = protectionCheckbox.checked;
    browser.storage.local.set({ protectionEnabled: enabled });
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
    const healthCheck = await fetch(`${API_URL}/api/health`, { method: 'GET' });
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

    const recent = history.slice(-3);
    recent.forEach(entry => {
      const dot = document.createElement('div');
      dot.className = 'history-dot';
      const dotColor = entry.tier === 'BLOCK' ? 'dot-block'
        : entry.tier === 'WARNING' ? 'dot-warning'
        : entry.tier === 'SUSPICIOUS' ? 'dot-suspicious'
        : 'dot-safe';
      
      let domain = entry.url;
      try { domain = new URL(entry.url).hostname; } catch {}
      
      dot.innerHTML = `<span class="dot-indicator ${dotColor}"></span><span>${domain}</span>`;
      dot.title = `${entry.url} — ${entry.tier}`;
      dotsContainer.appendChild(dot);
    });
  }
  renderHistory(storageLocal.scanHistory);

  function addToHistory(url, tier) {
    browser.storage.local.get({ scanHistory: [] }).then(data => {
      const history = data.scanHistory;
      history.push({ url, tier, time: Date.now() });
      const trimmed = history.slice(-10);
      browser.storage.local.set({ scanHistory: trimmed });
      renderHistory(trimmed);
    });
  }

  // -----------------------------------------------------------------------
  // Get current active tab and scan
  // -----------------------------------------------------------------------
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  const tab = tabs[0];
  let currentUrl = tab?.url || '';


  // -----------------------------------------------------------------------
  // Manual URL scan
  // -----------------------------------------------------------------------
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

  document.getElementById('manual-url').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') document.getElementById('manual-scan-btn').click();
  });

  // -----------------------------------------------------------------------
  // "Explain Why" button
  // -----------------------------------------------------------------------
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
      // Show simple, plain-English reasons only
      if (data.explanation && data.explanation.length > 0) {
        data.explanation.forEach(reason => {
          // Pick icon based on verdict
          const icon = data.verdict === 'Safe' ? '✅' : data.verdict === 'Phishing' ? '🚨' : '⚠️';
          html += `<div class="explain-item">${icon} ${reason}</div>`;
        });
      }
      // Skip raw feature names/SHAP values — keep it simple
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
        html += `<div class="explain-item" style="margin-top:8px;font-style:italic;font-size:11px;opacity:0.7;">${data.note}</div>`;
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

          // Method 2: Browser downloads API fallback
          try {
            const browserApi = typeof browser !== 'undefined' ? browser : (typeof chrome !== 'undefined' ? chrome : null);
            if (browserApi && browserApi.downloads && browserApi.downloads.download) {
              const b64 = btoa(unescape(encodeURIComponent(reportContent)));
              const dataUrl = 'data:text/plain;charset=utf-8;base64,' + b64;
              browserApi.downloads.download({
                url: dataUrl,
                filename: filename,
                saveAs: false
              });
            }
          } catch (dlErr) {
            console.debug("downloads attempt:", dlErr);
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

  // -----------------------------------------------------------------------
  // File scan / attachment upload
  // -----------------------------------------------------------------------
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
    e.target.value = '';
  });

  // -----------------------------------------------------------------------
  // Report false positive
  // -----------------------------------------------------------------------
  document.getElementById('report-btn').addEventListener('click', async () => {
    const btn = document.getElementById('report-btn');
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const tabId = tabs[0]?.id;
    
    if (!tabId) return;

    const storageData = await browser.storage.local.get(null); 
    const result = storageData[tabId] || storageData[tabId.toString()];

    if (!result) {
      btn.innerText = 'No scan data found';
      return;
    }

    btn.innerText = 'Reporting...';
    btn.disabled = true;

    try {
      const settings = await browser.storage.local.get({ apiUrl: 'http://localhost:8000' });
      const payload = {
        url: currentUrl,
        reported_verdict: 'false_positive',
        original_system_verdict: result.verdict || 'Unknown',
        original_confidence: result.confidence || 0.0,
        source: 'extension'
      };

      const response = await fetch(`${settings.apiUrl}/api/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (!response.ok) {
        const errText = await response.text();
        throw new Error(`API error (${response.status}): ${errText}`);
      }

      btn.innerText = 'Reported! Thank you.';
    } catch (err) {
      btn.innerText = 'Failed to report';
      console.error("Reporting failed:", err);
    }
    setTimeout(() => {
      btn.innerText = 'Report False Positive';
      btn.disabled = false;
    }, 3000);
  });

  // -----------------------------------------------------------------------
  // Analysis Breakdown toggle (existing feature)
  // -----------------------------------------------------------------------
  const featuresToggle = document.getElementById('features-toggle');
  if (featuresToggle) {
    featuresToggle.addEventListener('click', () => {
      document.getElementById('features-list').classList.toggle('hidden');
    });
  }

  // -----------------------------------------------------------------------
  // Check scannability and fetch result (Early returns must happen LAST)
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

  // Domain caching
  let domain = '';
  try { domain = new URL(currentUrl).hostname; } catch {}

  const cacheKey = `cache_${domain}`;
  const cached = await browser.storage.local.get(cacheKey);
  const cachedEntry = cached[cacheKey];

  if (cachedEntry && (Date.now() - cachedEntry.timestamp) < 5 * 60 * 1000) {
    if (cachedEntry.data && cachedEntry.data.tier !== 'ERROR') {
      renderResult(cachedEntry.data);
      return;
    }
  }

  // Poll local storage for results from background.js
  let retries = 0;
  const MAX_RETRIES = 8;
  const RETRY_INTERVAL = 300; // ms

  const checkResult = async () => {
    try {
      const data = await browser.storage.local.get(tab.id.toString());
      const result = data[tab.id];

      if (result && result.tier !== 'ERROR') {
        cacheResult(domain, result);
        renderResult(result);
        addToHistory(currentUrl, result.tier);
        return;
      }
    } catch (e) {
      console.warn('Storage read failed:', e);
    }

    retries++;
    if (retries < MAX_RETRIES) {
      setTimeout(checkResult, RETRY_INTERVAL);
    } else {
      if (!apiReachable) {
        showError('API unreachable');
        return;
      }
      try {
        const response = await fetch(`${API_URL}/api/check-url`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: currentUrl })
        });
        if (response.ok) {
          const freshData = await response.json();
          await browser.storage.local.set({ [tab.id]: freshData });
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

});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function cacheResult(domain, data) {
  if (!domain) return;
  const cacheKey = `cache_${domain}`;
  browser.storage.local.set({ [cacheKey]: { data, timestamp: Date.now() } });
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

  const verdictEl = document.getElementById('verdictValue');
  const badge = document.getElementById('tier-badge');
  const fill = document.getElementById('confidence-fill');
  const confidencePct = document.getElementById('confidence-pct');
  
  if (confidencePct) {
    const pct = (data.confidence * 100).toFixed(1);
    confidencePct.innerText = `${pct}%`;
    if (fill) fill.style.width = `${pct}%`;
  }

  if (badge) {
    badge.innerText = data.tier;
    badge.className = `badge ${data.tier.toLowerCase()}`;
  }

  if (verdictEl) {
    if (data.tier === 'BLOCK') {
      verdictEl.innerText = '⛔ Phishing Blocked';
      if (fill) fill.style.background = 'var(--danger)';
    } else if (data.tier === 'WARNING') {
      verdictEl.innerText = '⚠️ Likely Phishing';
      if (fill) fill.style.background = 'var(--warn)';
    } else if (data.tier === 'SUSPICIOUS') {
      verdictEl.innerText = '👀 Suspicious Site';
      if (fill) fill.style.background = 'var(--sus)';
    } else if (data.tier === 'ERROR') {
      verdictEl.innerText = '❌ Analysis Failed';
      if (fill) fill.style.background = '#334155';
      if (badge) badge.innerText = 'ERROR';
    } else {
      verdictEl.innerText = '✅ Looks Safe';
      if (fill) fill.style.background = 'var(--safe)';
      if (badge) badge.innerText = 'SAFE';
    }
  }

  // ── Populate Analysis Breakdown section ──
  const featuresList = document.getElementById('features-list');
  if (featuresList) {
    let breakdownHtml = '';

    // 1. Models Used
    if (data.models_used && data.models_used.length > 0) {
      breakdownHtml += '<div class="breakdown-group">';
      breakdownHtml += '<div class="breakdown-label">🧠 Models Used</div>';
      breakdownHtml += '<div class="breakdown-chips">';
      data.models_used.forEach(m => {
        const chipClass = m === 'GNN' ? 'chip-gnn' : m === 'WHOIS' ? 'chip-whois' : m === 'ThreatIntel' ? 'chip-ti' : 'chip-ml';
        breakdownHtml += `<span class="model-chip ${chipClass}">${m}</span>`;
      });
      breakdownHtml += '</div></div>';
    }

    // 2. GNN Domain Analysis
    const eb = data.ensemble_breakdown || {};
    if (eb.gnn_in_graph) {
      const gnnProb = (eb.gnn_score * 100).toFixed(1);
      const gnnColor = eb.gnn_score >= 0.7 ? 'var(--danger)' : eb.gnn_score >= 0.4 ? 'var(--sus)' : 'var(--safe)';
      breakdownHtml += '<div class="breakdown-group">';
      breakdownHtml += '<div class="breakdown-label">🔗 GNN Domain Graph</div>';
      breakdownHtml += `<div class="breakdown-row"><span>Domain in graph</span><span style="color:var(--safe)">✓ Yes</span></div>`;
      breakdownHtml += `<div class="breakdown-row"><span>GNN threat score</span><span style="color:${gnnColor}">${gnnProb}%</span></div>`;
      breakdownHtml += '</div>';
    } else {
      breakdownHtml += '<div class="breakdown-group">';
      breakdownHtml += '<div class="breakdown-label">🔗 GNN Domain Graph</div>';
      breakdownHtml += `<div class="breakdown-row"><span>Domain in graph</span><span style="color:var(--text-muted)">✗ Not found</span></div>`;
      breakdownHtml += `<div class="breakdown-row dim"><span>Verdict based on URL classifier only</span></div>`;
      breakdownHtml += '</div>';
    }

    // 3. Domain Intelligence (WHOIS)
    if (data.domain_age_days !== undefined && data.domain_age_days !== null) {
      breakdownHtml += '<div class="breakdown-group">';
      breakdownHtml += '<div class="breakdown-label">🌐 Domain Intelligence</div>';
      let ageText, ageColor;
      if (data.domain_age_days === -1) {
        ageText = 'Unknown';
        ageColor = 'var(--text-muted)';
      } else if (data.domain_age_days < 30) {
        ageText = `${data.domain_age_days} days (⚠️ Very new)`;
        ageColor = 'var(--danger)';
      } else if (data.domain_age_days < 90) {
        ageText = `${data.domain_age_days} days (Recently created)`;
        ageColor = 'var(--sus)';
      } else if (data.domain_age_days < 365) {
        ageText = `${data.domain_age_days} days`;
        ageColor = 'var(--text)';
      } else {
        const years = Math.floor(data.domain_age_days / 365);
        ageText = `${years}+ years (Established)`;
        ageColor = 'var(--safe)';
      }
      breakdownHtml += `<div class="breakdown-row"><span>Domain age</span><span style="color:${ageColor}">${ageText}</span></div>`;

      // Threat Intel
      if (data.threat_intel_match) {
        breakdownHtml += `<div class="breakdown-row"><span>Threat intel</span><span style="color:var(--danger)">⚠️ Match found${data.threat_intel_source ? ' (' + data.threat_intel_source + ')' : ''}</span></div>`;
      } else {
        breakdownHtml += `<div class="breakdown-row"><span>Threat intel</span><span style="color:var(--safe)">Clean</span></div>`;
      }
      breakdownHtml += '</div>';
    }

    // 4. Ensemble Breakdown scores
    if (eb.url_ml !== undefined) {
      breakdownHtml += '<div class="breakdown-group">';
      breakdownHtml += '<div class="breakdown-label">📊 Ensemble Scores</div>';
      const mlPct = (eb.url_ml * 100).toFixed(1);
      const mlColor = eb.url_ml >= 0.7 ? 'var(--danger)' : eb.url_ml >= 0.4 ? 'var(--sus)' : 'var(--safe)';
      breakdownHtml += `<div class="breakdown-row"><span>URL ML score</span><span style="color:${mlColor}">${mlPct}%</span></div>`;
      if (eb.domain_age_penalty > 0) {
        breakdownHtml += `<div class="breakdown-row"><span>Domain age penalty</span><span style="color:var(--sus)">+${(eb.domain_age_penalty * 100).toFixed(0)}%</span></div>`;
      }
      if (eb.threat_intel_boost) {
        breakdownHtml += `<div class="breakdown-row"><span>Threat intel boost</span><span style="color:var(--danger)">Applied</span></div>`;
      }
      breakdownHtml += '</div>';
    }

    // 5. Inference time
    if (data.inference_time_ms) {
      breakdownHtml += `<div class="breakdown-row dim" style="margin-top:6px;"><span>⚡ Analysis completed in ${data.inference_time_ms.toFixed(0)}ms</span></div>`;
    }

    featuresList.innerHTML = breakdownHtml || '<div class="breakdown-row dim">No breakdown data available.</div>';
  }

  // Update browser action badge (Firefox MV2)
  try {
    const text = data.tier === 'BLOCK' ? '!'
      : data.tier === 'WARNING' ? '‼'
      : data.tier === 'SUSPICIOUS' ? '?'
      : '✓';
    const color = data.tier === 'BLOCK' ? '#ef4444'
      : data.tier === 'WARNING' ? '#ea580c'
      : data.tier === 'SUSPICIOUS' ? '#f59e0b'
      : '#22c55e';
    browser.browserAction.setBadgeText({ text });
    browser.browserAction.setBadgeBackgroundColor({ color });
  } catch {}
}
