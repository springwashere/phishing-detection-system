/**
 * PhishGuard — Dashboard Application
 * ====================================
 * Fully functional dashboard integrated with the FastAPI backend.
 * 
 * Endpoints consumed:
 *   GET  /api/health        → API status + model readiness
 *   GET  /api/stats         → Aggregated scan statistics
 *   GET  /api/timeline      → Scan counts by day (chart data)
 *   GET  /api/recent-scans  → Paginated scan log table
 *   GET  /api/top-domains   → Most frequently scanned domains
 *   POST /api/check-url     → Quick URL scan
 *   POST /api/explain-url   → AI explanation for a verdict
 */

document.addEventListener('DOMContentLoaded', () => {
    // ─────────────────────────────────────────────────────────────────
    // 1. Configuration
    // ─────────────────────────────────────────────────────────────────
    const API_BASE = localStorage.getItem('phishguard_api') || 'http://localhost:8000';

    // ─────────────────────────────────────────────────────────────────
    // 1b. localStorage Cache Layer
    // ─────────────────────────────────────────────────────────────────
    const CACHE_PREFIX = 'pg_cache_';
    const CACHE_TTL = {
        stats:       30 * 1000,   // 30 seconds
        timeline:    60 * 1000,   // 1 minute
        recentScans: 30 * 1000,   // 30 seconds
        topDomains:  120 * 1000,  // 2 minutes
        health:      10 * 1000,   // 10 seconds
    };

    function cacheGet(key) {
        try {
            const raw = localStorage.getItem(CACHE_PREFIX + key);
            if (!raw) return null;
            const { data, expiry } = JSON.parse(raw);
            if (Date.now() > expiry) {
                localStorage.removeItem(CACHE_PREFIX + key);
                return null;
            }
            return data;
        } catch { return null; }
    }

    function cacheSet(key, data, ttlMs) {
        try {
            localStorage.setItem(CACHE_PREFIX + key, JSON.stringify({
                data,
                expiry: Date.now() + ttlMs,
            }));
        } catch { /* localStorage full — silently ignore */ }
    }

    // State
    let timelineChart = null;
    let verdictChart = null;
    let currentDays = 7;
    let scanOffset = 0;
    const scanLimit = 20;
    let isLoadingMore = false;

    // ─────────────────────────────────────────────────────────────────
    // 2. DOM References  (mapped to actual HTML element IDs)
    // ─────────────────────────────────────────────────────────────────
    const els = {
        // Navigation status
        statusDot:    document.querySelector('#api-status .status-dot'),
        statusText:   document.querySelector('#api-status .status-text'),

        // Stat card values
        totalValue:   document.getElementById('stat-total-value'),
        totalSub:     document.getElementById('stat-total-sub'),
        phishValue:   document.getElementById('stat-phishing-value'),
        phishSub:     document.getElementById('stat-phishing-sub'),
        safeValue:    document.getElementById('stat-safe-value'),
        safeSub:      document.getElementById('stat-safe-sub'),
        perfValue:    document.getElementById('stat-perf-value'),
        perfSub:      document.getElementById('stat-perf-sub'),

        // Charts
        timelineCanvas: document.getElementById('timeline-chart'),
        verdictCanvas:  document.getElementById('verdict-chart'),
        verdictLegend:  document.getElementById('verdict-legend'),

        // Recent scans table
        recentTbody:  document.getElementById('recent-tbody'),
        loadMoreBtn:  document.getElementById('load-more-btn'),

        // Side panels
        domainList:   document.getElementById('domain-list'),
        modelStatus:  document.getElementById('model-status'),

        // Quarantine
        quarantineTbody: document.getElementById('quarantine-tbody'),
        quarantineCount: document.getElementById('quarantine-count'),

        // Quick scanner
        scanInput:    document.getElementById('scan-input'),
        scanBtn:      document.getElementById('scan-btn'),
        overlay:      document.getElementById('scan-result-overlay'),
        closeBtn:     document.getElementById('close-scan-result'),
        resultIcon:   document.getElementById('result-icon'),
        resultVerdict:document.getElementById('result-verdict'),
        resultConf:   document.getElementById('result-confidence'),
        resultUrl:    document.getElementById('result-url'),
        resultDetails:document.getElementById('result-details'),
        resultMeta:   document.getElementById('result-meta'),
        resultHeader: document.getElementById('scan-result-header'),

        // Controls
        refreshBtn:   document.getElementById('refresh-btn'),
        dayChips:     document.querySelectorAll('.card-controls .chip[data-days]'),
    };

    // ─────────────────────────────────────────────────────────────────
    // 3. Initialize Lucide Icons
    // ─────────────────────────────────────────────────────────────────
    function initIcons() {
        if (window.lucide) {
            lucide.createIcons();
        }
    }
    initIcons();

    // ─────────────────────────────────────────────────────────────────
    // 4. Health Monitoring & Status Indicator
    // ─────────────────────────────────────────────────────────────────
    async function checkHealth() {
        try {
            const res = await fetch(`${API_BASE}/api/health`);
            if (res.ok) {
                const data = await res.json();
                setStatus('online', 'API Online');
                renderModelStatus(data.models || {});
                hideOfflineBanner();
                return true;
            }
        } catch (e) { /* fall through */ }

        setStatus('offline', 'API Offline');
        showOfflineBanner();
        renderModelStatus({});
        return false;
    }

    function setStatus(state, text) {
        if (els.statusDot) {
            els.statusDot.className = `status-dot ${state}`;
        }
        if (els.statusText) {
            els.statusText.textContent = text;
        }
    }

    function showOfflineBanner() {
        let banner = document.getElementById('pg-offline-banner');
        if (!banner) {
            banner = document.createElement('div');
            banner.id = 'pg-offline-banner';
            banner.style.cssText = `
                background: linear-gradient(135deg, #ef4444, #dc2626);
                color: white; text-align: center; padding: 10px 20px;
                position: fixed; top: 0; left: 0; width: 100%;
                z-index: 99999; font-weight: 600; font-family: 'Inter', sans-serif;
                font-size: 0.85rem; letter-spacing: 0.02em;
                box-shadow: 0 4px 20px rgba(239, 68, 68, 0.3);
            `;
            banner.innerHTML = `
                <span style="margin-right: 8px;">⚠️</span>
                API offline — showing cached data
                <button onclick="this.parentElement.style.display='none'"
                    style="margin-left: 20px; background: rgba(255,255,255,0.2);
                    border: none; color: white; padding: 4px 12px; border-radius: 4px;
                    cursor: pointer; font-size: 0.75rem;">Dismiss</button>
            `;
            document.body.appendChild(banner);
        }
        banner.style.display = 'block';
    }

    function hideOfflineBanner() {
        const banner = document.getElementById('pg-offline-banner');
        if (banner) banner.style.display = 'none';
    }

    // ─────────────────────────────────────────────────────────────────
    // 5. Statistics Cards (with localStorage cache)
    // ─────────────────────────────────────────────────────────────────
    function renderStats(stats) {
        animateCounter(els.totalValue, stats.total_scans);
        animateCounter(els.phishValue, stats.total_phishing);
        animateCounter(els.safeValue, stats.total_safe);

        if (els.perfValue) {
            const ms = stats.avg_inference_ms || 0;
            animateCounter(els.perfValue, Math.round(ms), 'ms');
        }

        if (els.totalSub) els.totalSub.textContent = `today: ${(stats.scans_today || 0).toLocaleString()}`;
        if (els.phishSub) els.phishSub.textContent = `today: ${(stats.phishing_today || 0).toLocaleString()}`;

        if (els.safeSub) {
            const pct = stats.total_scans > 0
                ? ((stats.total_safe / stats.total_scans) * 100).toFixed(1)
                : '0.0';
            els.safeSub.textContent = `${pct}% of total`;
        }

        if (els.perfSub) {
            const target = 200;
            const avg = stats.avg_inference_ms || 0;
            els.perfSub.textContent = avg <= target ? '✓ within target' : `target: <${target}ms`;
        }

        updateVerdictChart(stats);
    }

    async function loadStats() {
        // Serve cached data instantly while fetching fresh data
        const cached = cacheGet('stats');
        if (cached) renderStats(cached);

        try {
            const res = await fetch(`${API_BASE}/api/stats`);
            if (!res.ok) return;
            const stats = await res.json();
            cacheSet('stats', stats, CACHE_TTL.stats);
            renderStats(stats);
        } catch (e) {
            console.error('Failed to load stats:', e);
        }
    }

    /** Animate a counter element from 0 to target value */
    function animateCounter(el, target, suffix = '') {
        if (!el) return;
        const duration = 600;
        const start = performance.now();
        const from = parseInt(el.textContent) || 0;

        function tick(now) {
            const progress = Math.min((now - start) / duration, 1);
            const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
            const current = Math.round(from + (target - from) * eased);
            el.textContent = current.toLocaleString() + suffix;
            if (progress < 1) requestAnimationFrame(tick);
            else el.classList.add('counting');
        }
        requestAnimationFrame(tick);
        // Remove animation class after transition
        setTimeout(() => el.classList.remove('counting'), 700);
    }

    // ─────────────────────────────────────────────────────────────────
    // 6. Timeline Chart (Scan Activity — Line chart)
    // ─────────────────────────────────────────────────────────────────
    async function loadTimeline(days = 7) {
        try {
            const res = await fetch(`${API_BASE}/api/timeline?days=${days}`);
            if (!res.ok) return;
            const data = await res.json();

            if (!window.Chart || !els.timelineCanvas) return;

            const labels = data.map(p => {
                // Format date label nicely
                const d = new Date(p.timestamp);
                return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
            });
            const phishData = data.map(p => p.phishing);
            const safeData = data.map(p => p.safe);
            const susData = data.map(p => p.suspicious);

            if (timelineChart) {
                // Update existing chart
                timelineChart.data.labels = labels;
                timelineChart.data.datasets[0].data = phishData;
                timelineChart.data.datasets[1].data = safeData;
                timelineChart.data.datasets[2].data = susData;
                timelineChart.update('none');
            } else {
                // Create new chart
                const ctx = els.timelineCanvas.getContext('2d');
                timelineChart = new Chart(ctx, {
                    type: 'line',
                    data: {
                        labels,
                        datasets: [
                            {
                                label: 'Phishing',
                                data: phishData,
                                borderColor: '#ef4444',
                                backgroundColor: 'rgba(239, 68, 68, 0.08)',
                                fill: true,
                                tension: 0.4,
                                borderWidth: 2,
                                pointRadius: 4,
                                pointBackgroundColor: '#ef4444',
                                pointBorderColor: 'rgba(239, 68, 68, 0.3)',
                                pointBorderWidth: 3,
                                pointHoverRadius: 6,
                            },
                            {
                                label: 'Safe',
                                data: safeData,
                                borderColor: '#10b981',
                                backgroundColor: 'rgba(16, 185, 129, 0.08)',
                                fill: true,
                                tension: 0.4,
                                borderWidth: 2,
                                pointRadius: 4,
                                pointBackgroundColor: '#10b981',
                                pointBorderColor: 'rgba(16, 185, 129, 0.3)',
                                pointBorderWidth: 3,
                                pointHoverRadius: 6,
                            },
                            {
                                label: 'Suspicious',
                                data: susData,
                                borderColor: '#f59e0b',
                                backgroundColor: 'rgba(245, 158, 11, 0.05)',
                                fill: true,
                                tension: 0.4,
                                borderWidth: 2,
                                pointRadius: 3,
                                pointBackgroundColor: '#f59e0b',
                                pointHoverRadius: 5,
                                borderDash: [4, 4],
                            },
                        ]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        interaction: { intersect: false, mode: 'index' },
                        scales: {
                            y: {
                                beginAtZero: true,
                                grid: {
                                    color: 'rgba(255, 255, 255, 0.04)',
                                    borderDash: [2, 4],
                                },
                                ticks: {
                                    color: '#64748b',
                                    font: { family: "'Inter', sans-serif", size: 11 },
                                    padding: 8,
                                },
                            },
                            x: {
                                grid: { display: false },
                                ticks: {
                                    color: '#64748b',
                                    font: { family: "'Inter', sans-serif", size: 11 },
                                    padding: 8,
                                },
                            },
                        },
                        plugins: {
                            legend: {
                                position: 'top',
                                align: 'end',
                                labels: {
                                    color: '#94a3b8',
                                    font: { family: "'Inter', sans-serif", size: 12 },
                                    boxWidth: 12,
                                    boxHeight: 12,
                                    borderRadius: 3,
                                    useBorderRadius: true,
                                    padding: 16,
                                },
                            },
                            tooltip: {
                                backgroundColor: 'rgba(15, 15, 35, 0.95)',
                                borderColor: 'rgba(255, 255, 255, 0.1)',
                                borderWidth: 1,
                                cornerRadius: 8,
                                titleFont: { family: "'Inter', sans-serif", weight: '600' },
                                bodyFont: { family: "'Inter', sans-serif" },
                                padding: 12,
                            },
                        },
                    },
                });
            }
        } catch (e) {
            console.error('Failed to load timeline:', e);
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // 7. Verdict Doughnut Chart
    // ─────────────────────────────────────────────────────────────────
    function updateVerdictChart(stats) {
        if (!window.Chart || !els.verdictCanvas) return;

        const segments = [
            { label: 'Safe',        value: stats.total_safe,        color: '#10b981' },
            { label: 'Phishing',    value: stats.total_phishing,    color: '#ef4444' },
            { label: 'Suspicious',  value: stats.total_suspicious,  color: '#f59e0b' },
        ];

        if (verdictChart) {
            verdictChart.data.datasets[0].data = segments.map(s => s.value);
            verdictChart.update('none');
        } else {
            const ctx = els.verdictCanvas.getContext('2d');
            verdictChart = new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: segments.map(s => s.label),
                    datasets: [{
                        data: segments.map(s => s.value),
                        backgroundColor: segments.map(s => s.color),
                        borderColor: 'rgba(15, 15, 35, 0.9)',
                        borderWidth: 3,
                        hoverBorderWidth: 0,
                        hoverOffset: 6,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: '68%',
                    plugins: {
                        legend: { display: false },
                        tooltip: {
                            backgroundColor: 'rgba(15, 15, 35, 0.95)',
                            borderColor: 'rgba(255, 255, 255, 0.1)',
                            borderWidth: 1,
                            cornerRadius: 8,
                            titleFont: { family: "'Inter', sans-serif", weight: '600' },
                            bodyFont: { family: "'Inter', sans-serif" },
                            padding: 12,
                            callbacks: {
                                label: (ctx) => {
                                    const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                                    const pct = total > 0 ? ((ctx.parsed / total) * 100).toFixed(1) : '0.0';
                                    return ` ${ctx.label}: ${ctx.parsed.toLocaleString()} (${pct}%)`;
                                },
                            },
                        },
                    },
                },
            });
        }

        // Render custom legend
        renderVerdictLegend(segments);
    }

    function renderVerdictLegend(segments) {
        if (!els.verdictLegend) return;
        const total = segments.reduce((a, s) => a + s.value, 0);

        els.verdictLegend.innerHTML = segments.map(s => {
            const pct = total > 0 ? ((s.value / total) * 100).toFixed(1) : '0.0';
            return `
                <div class="legend-item">
                    <span class="legend-dot" style="background: ${s.color}"></span>
                    <span>${s.label}</span>
                    <span style="color: var(--text-primary); font-weight: 600; margin-left: 4px;">${pct}%</span>
                </div>
            `;
        }).join('');
    }

    // ─────────────────────────────────────────────────────────────────
    // 8. Recent Scans Table
    // ─────────────────────────────────────────────────────────────────
    async function loadRecentScans(append = false) {
        // Only cache the first page (offset=0, non-append)
        if (!append && scanOffset === 0) {
            const cached = cacheGet('recentScans');
            if (cached) {
                try {
                    renderRecentScans(cached.results || [], false);
                    if (els.loadMoreBtn) {
                        const hasMore = (cached.total || 0) > cached.results.length;
                        els.loadMoreBtn.style.display = hasMore ? 'inline-flex' : 'none';
                    }
                } catch { /* stale cache structure */ }
            }
        }

        try {
            const res = await fetch(`${API_BASE}/api/recent-scans?limit=${scanLimit}&offset=${scanOffset}`);
            if (!res.ok) return;
            const data = await res.json();

            const scans = data.results || [];

            // Cache the first page for instant reload
            if (!append && scanOffset === 0) {
                cacheSet('recentScans', data, CACHE_TTL.recentScans);
            }

            if (!els.recentTbody) return;

            if (!append) els.recentTbody.innerHTML = '';

            if (scans.length === 0 && !append) {
                els.recentTbody.innerHTML = `
                    <tr class="placeholder-row">
                        <td colspan="5" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            No scans recorded yet. Use the scanner above to analyze a URL.
                        </td>
                    </tr>`;
                return;
            }

            scans.forEach(scan => {
                const tr = document.createElement('tr');

                // Truncate URL
                let url = scan.target || '';
                const fullUrl = url;
                if (url.length > 55) url = url.slice(0, 52) + '…';

                // Time
                const timeStr = scan.created_at
                    ? formatTimeAgo(new Date(scan.created_at))
                    : 'N/A';

                // Verdict badge
                const verdictClass = (scan.verdict || 'Unknown').toLowerCase().replace(/\s+/g, '-');

                // Tier badge
                const tier = scan.tier || 'SAFE';

                // Confidence bar
                const conf = ((scan.confidence || 0) * 100).toFixed(1);
                const confColor = getConfidenceColor(scan.confidence || 0, tier);

                tr.innerHTML = `
                    <td class="url-cell" title="${escapeHtml(fullUrl)}">${escapeHtml(url)}</td>
                    <td><span class="verdict-badge ${verdictClass}">${scan.verdict || 'Unknown'}</span></td>
                    <td>
                        <span class="confidence-bar">
                            <span class="confidence-fill" style="width: ${conf}%; background: ${confColor};"></span>
                        </span>
                        <span style="font-size: 0.75rem; color: var(--text-secondary);">${conf}%</span>
                    </td>
                    <td><span class="tier-badge ${tier}">${tier}</span></td>
                    <td class="time-cell">${timeStr}</td>
                `;
                
                // Make the row clickable to show details
                tr.style.cursor = 'pointer';
                tr.addEventListener('click', () => {
                    // Reconstruct data object expected by showResultCard
                    const scanData = {
                        url: scan.target,
                        verdict: scan.verdict,
                        tier: scan.tier,
                        confidence: scan.confidence,
                        features: scan.features || {},
                        explanation: scan.features ? ["Threat analysis generated from historical log."] : ["No explanation available."]
                    };
                    showResultCard(scanData);
                });
                
                els.recentTbody.appendChild(tr);
            });

            // Show/hide load more
            if (els.loadMoreBtn) {
                const hasMore = (data.total || 0) > scanOffset + scans.length;
                els.loadMoreBtn.style.display = hasMore ? 'inline-flex' : 'none';
            }

        } catch (e) {
            console.error('Failed to load recent scans:', e);
            if (!els.recentTbody) return;
            if (scanOffset === 0) {
                els.recentTbody.innerHTML = `
                    <tr class="placeholder-row">
                        <td colspan="5" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            Unable to load scans. Check API connection.
                        </td>
                    </tr>`;
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // 9. Top Scanned Domains
    // ─────────────────────────────────────────────────────────────────
    async function loadTopDomains() {
        if (!els.domainList) return;

        // Serve cached domains instantly
        const cached = cacheGet('topDomains');
        if (cached) renderTopDomains(cached);

        try {
            const res = await fetch(`${API_BASE}/api/top-domains?limit=8`);
            if (!res.ok) return;
            const domains = await res.json();
            cacheSet('topDomains', domains, CACHE_TTL.topDomains);
            renderTopDomains(domains);

        } catch (e) {
            console.error('Failed to load top domains:', e);
            if (!cached) {
                els.domainList.innerHTML = `
                    <div class="placeholder-row" style="font-size: 0.8rem;">
                        Unable to load domains
                    </div>`;
            }
        }
    }

    function renderTopDomains(domains) {
        if (!els.domainList) return;

        if (domains.length === 0) {
            els.domainList.innerHTML = `
                <div class="placeholder-row" style="font-size: 0.8rem;">
                    No domains scanned yet
                </div>`;
            return;
        }

        els.domainList.innerHTML = domains.map((d, i) => {
            let displayName = d.domain || '';
            try {
                const u = new URL(displayName);
                displayName = u.hostname;
            } catch { /* use as-is */ }
            if (displayName.length > 30) displayName = displayName.slice(0, 27) + '…';

            const threatLabel = d.phishing_count > 0
                ? `<span style="color: var(--red); font-size: 0.6rem;">${d.phishing_count} threats</span>`
                : `<span style="color: var(--green); font-size: 0.6rem;">clean</span>`;

            return `
                <div class="domain-item">
                    <div class="domain-rank">${i + 1}</div>
                    <div class="domain-info">
                        <div class="domain-name" title="${escapeHtml(d.domain)}">${escapeHtml(displayName)}</div>
                        <div class="domain-meta">${threatLabel}</div>
                    </div>
                    <div class="domain-count">${d.scan_count}</div>
                </div>
            `;
        }).join('');
    }

    // ─────────────────────────────────────────────────────────────────
    // 9b. Quarantine Buffer
    // ─────────────────────────────────────────────────────────────────
    async function loadQuarantine() {
        if (!els.quarantineTbody) return;

        try {
            const res = await fetch(`${API_BASE}/api/reports/quarantine?limit=20`);
            if (!res.ok) return;
            const reports = await res.json();

            if (els.quarantineCount) {
                els.quarantineCount.textContent = `${reports.length} Pending`;
                els.quarantineCount.className = reports.length > 0 ? 'badge badge-warning' : 'badge badge-safe';
            }

            if (reports.length === 0) {
                els.quarantineTbody.innerHTML = `
                    <tr class="placeholder-row">
                        <td colspan="5" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            Quarantine buffer is empty. No user reports pending review.
                        </td>
                    </tr>`;
                return;
            }

            els.quarantineTbody.innerHTML = reports.map(rpt => {
                const url = rpt.url || '';
                const displayUrl = url.length > 50 ? url.slice(0, 47) + '…' : url;
                
                // SQLite timestamps are "YYYY-MM-DD HH:MM:SS" (not ISO 8601)
                // We convert to ISO "YYYY-MM-DDTHH:MM:SSZ" for cross-browser parsing
                let dateObj = new Date();
                if (rpt.created_at) {
                    const isoStr = rpt.created_at.replace(' ', 'T') + 'Z';
                    dateObj = new Date(isoStr);
                }
                const timeStr = isNaN(dateObj.getTime()) ? 'N/A' : formatTimeAgo(dateObj);
                
                return `
                    <tr>
                        <td class="url-cell" title="${escapeHtml(url)}">${escapeHtml(displayUrl)}</td>
                        <td><span class="verdict-badge suspicious">${escapeHtml(rpt.reported_verdict.replace('_', ' '))}</span></td>
                        <td><span class="verdict-badge unknown">${escapeHtml(rpt.original_system_verdict)}</span></td>
                        <td class="status-cell">${escapeHtml(rpt.status)}</td>
                        <td class="time-cell">${timeStr}</td>
                    </tr>
                `;
            }).join('');

        } catch (e) {
            console.error('Failed to load quarantine:', e);
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // 10. Model Status Panel
    // ─────────────────────────────────────────────────────────────────
    function renderModelStatus(models) {
        if (!els.modelStatus) return;

        if (!models || Object.keys(models).length === 0) {
            els.modelStatus.innerHTML = `
                <div class="model-item">
                    <span class="model-name">No model data</span>
                    <span class="model-badge pending">
                        <span style="width:7px;height:7px;border-radius:50%;background:var(--text-muted);display:inline-block;margin-right:4px;"></span>
                        offline
                    </span>
                </div>`;
            return;
        }

        els.modelStatus.innerHTML = Object.entries(models).map(([name, status]) => {
            const isLoaded = status === true || status === 'loaded' || status === 'ready';
            const dotColor = isLoaded ? 'var(--green)' : 'var(--red)';
            const label = isLoaded ? 'loaded' : 'unavailable';
            const badgeClass = isLoaded ? 'loaded' : 'pending';

            // Format model name nicely
            const displayName = name
                .replace(/_/g, ' ')
                .replace(/\b\w/g, c => c.toUpperCase());

            return `
                <div class="model-item">
                    <span class="model-name">${displayName}</span>
                    <span class="model-badge ${badgeClass}">
                        <span style="width:7px;height:7px;border-radius:50%;background:${dotColor};display:inline-block;margin-right:4px;box-shadow:${isLoaded ? '0 0 6px var(--green-glow)' : 'none'};"></span>
                        ${label}
                    </span>
                </div>
            `;
        }).join('');
    }

    // ─────────────────────────────────────────────────────────────────
    // 11. Quick URL Scanner
    // ─────────────────────────────────────────────────────────────────
    async function performScan() {
        const url = els.scanInput?.value.trim();
        if (!url) return;

        // Disable button, show loading
        if (els.scanBtn) {
            els.scanBtn.disabled = true;
            els.scanBtn.classList.add('spinning');
        }

        try {
            const res = await fetch(`${API_BASE}/api/check-url`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url }),
            });

            if (!res.ok) throw new Error(`API error: ${res.status}`);
            const data = await res.json();

            showResultCard(data);
            
            if (data.sandbox_needed) {
                runSandboxAnalysis(url, data);
            }

            // Refresh background data
            scanOffset = 0;
            fetchDashboardData();

        } catch (err) {
            console.error('Scan failed:', err);
            showErrorCard('Failed to scan URL. Is the backend currently running?');
        } finally {
            if (els.scanBtn) {
                els.scanBtn.disabled = false;
                els.scanBtn.classList.remove('spinning');
            }
        }
    }
    
    async function runSandboxAnalysis(url, baseData) {
        const meta = document.getElementById('result-meta');
        if (!meta) return;
        
        const loadUI = document.createElement('div');
        loadUI.id = 'sandbox-loading';
        loadUI.innerHTML = `
            <div style="margin-top: 15px; padding: 15px; background: rgba(245, 158, 11, 0.1); border-radius: 8px; border: 1px solid rgba(245, 158, 11, 0.3); display: flex; align-items: center;">
                <div class="spinner" style="width: 20px; height: 20px; margin-right: 10px; border-color: var(--warning); border-top-color: transparent;"></div>
                <span style="color: var(--warning); font-weight: 600; font-size: 14px;">Running deep Sandbox analysis...</span>
            </div>`;
        meta.appendChild(loadUI);
        
        try {
            const res = await fetch(`${API_BASE}/api/sandbox-check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: url })
            });
            const sandboxData = await res.json();
            
            const loader = document.getElementById('sandbox-loading');
            if (loader) loader.remove();
            
            // Render sandbox results
            const sandboxUI = document.createElement('div');
            sandboxUI.style.cssText = `margin-top: 15px; padding: 15px; background: rgba(0,0,0,0.2); border-radius: 8px;`;
            
            let html = `<h3 style="margin: 0 0 10px 0; font-size: 14px; color: var(--text-primary); border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 5px;">Deep Sandbox Evidence</h3>`;
            html += `<ul style="margin: 0; padding-left: 20px; font-size: 13px; color: var(--text-secondary); line-height: 1.6;">`;
            
            let escalated = false;
            if (sandboxData.has_password_form) { html += `<li style="color: var(--danger); font-weight: bold;">Hidden credential form detected!</li>`; escalated = true; }
            if (sandboxData.has_hidden_iframe) { html += `<li style="color: var(--warning);">Hidden/Invisible IFrame detected</li>`; escalated = true; }
            
            html += `<li>Page Title: ${escapeHtml(sandboxData.page_title || 'N/A')}</li>`;
            html += `<li>Suspicious Dialogs Blocked: ${sandboxData.suspicious_dialogs || 0}</li>`;
            if (sandboxData.links_extracted > 0) html += `<li>Links Extracted: ${sandboxData.links_extracted}</li>`;
            html += `</ul>`;
            
            if (sandboxData.screenshot_base64) {
                html += `<div style="margin-top: 15px;">
                    <div style="font-size: 12px; margin-bottom: 5px; color: var(--text-muted);">Visual Evidence (Playwright Snapshot):</div>
                    <img src="data:image/jpeg;base64,${sandboxData.screenshot_base64}" style="width: 100%; border-radius: 4px; border: 1px solid rgba(255,255,255,0.1); box-shadow: 0 4px 6px rgba(0,0,0,0.3);" alt="Sandbox Screenshot">
                </div>`;
            }
            
            sandboxUI.innerHTML = html;
            meta.appendChild(sandboxUI);
            
            // Escalate UI if threat found
            if (escalated && baseData.tier !== 'BLOCK') {
                const icon = document.getElementById('result-icon');
                const verdict = document.getElementById('result-verdict');
                if (icon) {
                    icon.textContent = 'X';
                    icon.className = 'result-icon phishing';
                }
                if (verdict) {
                    verdict.textContent = 'Threat Detected (Escalated)';
                    verdict.style.color = '#ef4444';
                }
                // Also trigger background refresh since the backend DB was just updated to BLOCK
                setTimeout(fetchDashboardData, 500);
            }
            
        } catch (e) {
            console.error(e);
            const loader = document.getElementById('sandbox-loading');
            if (loader) {
                loader.innerHTML = `<span style="color: var(--danger); font-size: 14px;">Sandbox check failed to execute.</span>`;
            }
        }
    }

    function showResultCard(data) {
        if (!els.overlay) return;

        // Activate overlay (uses CSS .active class for transitions)
        els.overlay.classList.add('active');
        els.overlay.style.display = 'flex';

        // URL
        if (els.resultUrl) els.resultUrl.textContent = data.url;

        // Confidence
        const pct = ((data.confidence || 0) * 100).toFixed(1);
        if (els.resultConf) els.resultConf.textContent = `${pct}% Confidence`;

        // Tier / Verdict mapping
        const tier = data.tier || 'SAFE';
        const verdictMap = {
            BLOCK:      { icon: 'X', color: '#ef4444', bgClass: 'phishing',  label: 'Threat Detected' },
            WARNING:    { icon: '!', color: '#f97316', bgClass: 'warning',   label: 'Likely Threat' },
            SUSPICIOUS: { icon: '?', color: '#f59e0b', bgClass: 'suspicious',label: 'Suspicious URL' },
            SAFE:       { icon: '✓', color: '#10b981', bgClass: 'safe',      label: 'Looks Safe' },
            ERROR:      { icon: '-', color: '#94a3b8', bgClass: 'unknown',   label: 'Unknown' },
        };
        const vm = verdictMap[tier] || verdictMap.SAFE;

        if (els.resultIcon) {
            els.resultIcon.textContent = vm.icon;
            els.resultIcon.className = `result-icon ${vm.bgClass}`;
            els.resultIcon.style.fontSize = '2.5rem';
        }

        if (els.resultVerdict) {
            els.resultVerdict.textContent = vm.label;
            els.resultVerdict.style.color = vm.color;
        }

        // Security: Feature breakdown removed to prevent adversarial reverse engineering.
        if (els.resultDetails) {
            els.resultDetails.innerHTML = '';
        }

        // Meta chips
        if (els.resultMeta) {
            const timeChip = data.inference_time_ms
                ? `<span class="meta-chip" style="background: rgba(6,182,212,0.1); color: var(--cyan);">⚡ ${data.inference_time_ms.toFixed(0)}ms</span>`
                : '';

            els.resultMeta.innerHTML = `${timeChip}`;

            // Add "Explain Why" button
            const explainBtn = document.createElement('button');
            explainBtn.textContent = 'Explain Why';
            explainBtn.style.cssText = `
                margin-top: 1rem; padding: 0.6rem 1.2rem; width: 100%;
                background: var(--grad-purple); color: white; border: none;
                border-radius: 8px; cursor: pointer; font-weight: 600;
                font-family: 'Inter', sans-serif; font-size: 0.8rem;
                transition: all 0.2s ease; opacity: 0.9;
            `;
            explainBtn.onmouseenter = () => explainBtn.style.opacity = '1';
            explainBtn.onmouseleave = () => explainBtn.style.opacity = '0.9';

            explainBtn.addEventListener('click', async () => {
                explainBtn.textContent = 'Generating explanation…';
                explainBtn.disabled = true;
                explainBtn.style.opacity = '0.6';

                try {
                    const res = await fetch(`${API_BASE}/api/explain-url`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ url: data.url }),
                    });
                    const explanation = await res.json();

                    const container = document.createElement('div');
                    container.style.cssText = `
                        margin-top: 1rem; padding: 1rem;
                        background: rgba(139, 92, 246, 0.08);
                        border-left: 3px solid var(--purple);
                        border-radius: 0 8px 8px 0;
                        text-align: left; font-size: 0.8rem;
                        color: var(--text-secondary);
                    `;

                    const reasons = explanation.explanation || [];
                    container.innerHTML = `
                        <div style="font-weight: 600; color: var(--text-primary); margin-bottom: 0.5rem;">
                            AI Analysis
                        </div>
                        <ul style="margin: 0; padding-left: 1.2rem; line-height: 1.6;">
                            ${reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')}
                        </ul>
                    `;

                    els.resultMeta.appendChild(container);
                    explainBtn.remove();
                } catch (e) {
                    explainBtn.textContent = 'Explanation unavailable';
                    explainBtn.style.background = 'rgba(239, 68, 68, 0.15)';
                    explainBtn.style.color = 'var(--red)';
                    setTimeout(() => {
                        explainBtn.textContent = 'Retry Explanation';
                        explainBtn.disabled = false;
                        explainBtn.style.opacity = '0.9';
                        explainBtn.style.background = 'var(--grad-purple)';
                        explainBtn.style.color = 'white';
                    }, 3000);
                }
            });

            els.resultMeta.appendChild(explainBtn);

            // Add "Report Misclassification" button
            const reportBtn = document.createElement('button');
            reportBtn.textContent = 'Report Misclassification';
            reportBtn.style.cssText = `
                margin-top: 0.5rem; padding: 0.6rem 1.2rem; width: 100%;
                background: transparent; color: var(--text-muted); border: 1px solid var(--border);
                border-radius: 8px; cursor: pointer; font-weight: 500;
                font-family: 'Inter', sans-serif; font-size: 0.75rem;
                transition: all 0.2s ease;
            `;
            reportBtn.onmouseenter = () => {
                reportBtn.style.borderColor = 'var(--red)';
                reportBtn.style.color = 'var(--red)';
            };
            reportBtn.onmouseleave = () => {
                reportBtn.style.borderColor = 'var(--border)';
                reportBtn.style.color = 'var(--text-muted)';
            };

            reportBtn.addEventListener('click', async () => {
                const confirmed = confirm("Report this URL as a misclassification? It will be added to the quarantine buffer for review.");
                if (!confirmed) return;

                reportBtn.textContent = 'Submitting report…';
                reportBtn.disabled = true;

                try {
                    const verdict = data.verdict || 'Unknown';
                    const isFalsePositive = (verdict === 'Phishing' || verdict === 'Likely Phishing');
                    
                    const payload = {
                        url: data.url,
                        reported_verdict: isFalsePositive ? 'false_positive' : 'missed_phishing',
                        original_system_verdict: verdict,
                        original_confidence: data.confidence || 0.0,
                        source: 'dashboard'
                    };

                    const res = await fetch(`${API_BASE}/api/report`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(payload),
                    });

                    if (!res.ok) throw new Error('Failed to submit report');
                    
                    reportBtn.textContent = '✓ Reported Successfully';
                    reportBtn.style.color = 'var(--green)';
                    reportBtn.style.borderColor = 'var(--green)';
                    
                    // Refresh quarantine buffer
                    setTimeout(loadQuarantine, 500);
                } catch (e) {
                    reportBtn.textContent = 'Failed to report';
                    reportBtn.style.color = 'var(--red)';
                    setTimeout(() => {
                        reportBtn.textContent = 'Report Misclassification';
                        reportBtn.disabled = false;
                    }, 3000);
                }
            });

            els.resultMeta.appendChild(reportBtn);
        }
    }

    function showErrorCard(message) {
        if (!els.overlay) return;
        els.overlay.classList.add('active');
        els.overlay.style.display = 'flex';

        if (els.resultIcon) {
            els.resultIcon.textContent = '❌';
            els.resultIcon.className = 'result-icon';
            els.resultIcon.style.fontSize = '2.5rem';
        }
        if (els.resultVerdict) {
            els.resultVerdict.textContent = 'Scan Failed';
            els.resultVerdict.style.color = 'var(--red)';
        }
        if (els.resultConf) els.resultConf.textContent = '';
        if (els.resultUrl) els.resultUrl.textContent = message;
        if (els.resultDetails) els.resultDetails.innerHTML = '';
        if (els.resultMeta) els.resultMeta.innerHTML = '';
    }

    function closeResultCard() {
        if (els.overlay) {
            els.overlay.classList.remove('active');
            // Wait for CSS transition before hiding
            setTimeout(() => {
                els.overlay.style.display = 'none';
            }, 300);
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // 12. Event Bindings
    // ─────────────────────────────────────────────────────────────────

    // Quick scan
    if (els.scanBtn) els.scanBtn.addEventListener('click', performScan);
    if (els.scanInput) {
        els.scanInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') performScan();
        });
    }

    // Close scan result
    if (els.closeBtn) els.closeBtn.addEventListener('click', closeResultCard);
    if (els.overlay) {
        els.overlay.addEventListener('click', (e) => {
            if (e.target === els.overlay) closeResultCard();
        });
    }

    // Refresh button
    if (els.refreshBtn) {
        els.refreshBtn.addEventListener('click', () => {
            els.refreshBtn.classList.add('spinning');
            scanOffset = 0;
            fetchDashboardData().finally(() => {
                setTimeout(() => els.refreshBtn.classList.remove('spinning'), 600);
            });
        });
    }

    // Timeline day selector chips
    els.dayChips.forEach(chip => {
        chip.addEventListener('click', () => {
            const days = parseInt(chip.dataset.days);
            if (isNaN(days)) return;

            // Toggle active state
            els.dayChips.forEach(c => c.classList.remove('active'));
            chip.classList.add('active');

            currentDays = days;
            loadTimeline(days);
        });
    });

    // Load more button
    if (els.loadMoreBtn) {
        els.loadMoreBtn.addEventListener('click', async () => {
            if (isLoadingMore) return;
            isLoadingMore = true;
            els.loadMoreBtn.textContent = 'Loading…';

            scanOffset += scanLimit;
            await loadRecentScans(true);

            els.loadMoreBtn.textContent = 'Load More';
            isLoadingMore = false;
        });
    }

    // ─────────────────────────────────────────────────────────────────
    // 13. Utility Functions
    // ─────────────────────────────────────────────────────────────────

    function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    function formatFeatureName(key) {
        return key
            .replace(/_/g, ' ')
            .replace(/\b\w/g, c => c.toUpperCase());
    }

    function formatTimeAgo(date) {
        const now = new Date();
        const diff = now - date;
        const mins = Math.floor(diff / 60000);
        const hours = Math.floor(diff / 3600000);
        const days = Math.floor(diff / 86400000);

        if (mins < 1) return 'Just now';
        if (mins < 60) return `${mins}m ago`;
        if (hours < 24) return `${hours}h ago`;
        if (days < 7) return `${days}d ago`;
        return date.toLocaleDateString('en-US', {
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
        });
    }

    function getConfidenceColor(confidence, tier) {
        if (tier === 'BLOCK') return '#ef4444';
        if (tier === 'WARNING') return '#f97316';
        if (tier === 'SUSPICIOUS') return '#f59e0b';
        return '#10b981';
    }

    // ─────────────────────────────────────────────────────────────────
    // 14. Orchestration & Auto-Refresh
    // ─────────────────────────────────────────────────────────────────
    async function fetchDashboardData() {
        const online = await checkHealth();

        // Fire all data loads in parallel
        await Promise.allSettled([
            loadStats(),
            loadTimeline(currentDays),
            loadRecentScans(),
            loadTopDomains(),
            loadQuarantine(),
        ]);

        // Re-initialize any new Lucide icons added dynamically
        initIcons();
    }

    // Initial load
    fetchDashboardData();

    // Auto-refresh every 30 seconds
    setInterval(fetchDashboardData, 30000);
});
