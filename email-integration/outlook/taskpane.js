Office.onReady((info) => {
    if (info.host === Office.HostType.Outlook) {
        document.getElementById("explainBtn").onclick = handleExplain;
        document.getElementById("reportBtn").onclick = handleReport;

        analyzeCurrentEmail();
    }
});

const API_URL = "https://localhost:3000";

function analyzeCurrentEmail() {
    const item = Office.context.mailbox.item;

    // Read subject from the currently open email
    const subject = item.subject || "";

    // Asynchronously read the HTML body for hidden content analysis
    item.body.getAsync(Office.CoercionType.Html, (result) => {
        if (result.status === Office.AsyncResultStatus.Succeeded) {
            const bodyHtml = result.value;
            sendToAPI(subject, bodyHtml);
        } else {
            showError("Could not read email body.");
        }
    });
}

async function sendToAPI(subject, bodyHtml) {
    try {
        // Extract plain text from HTML for the body field
        const tempDiv = document.createElement('div');
        tempDiv.innerHTML = bodyHtml;
        const plainBody = tempDiv.textContent || tempDiv.innerText || '';

        // Use the JSON endpoint which auto-extracts and scans all URLs
        const payload = {
            subject: subject,
            body: plainBody
        };

        const response = await fetch(`${API_URL}/api/check-email`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!response.ok) throw new Error("API request failed (" + response.status + ")");
        const data = await response.json();

        renderResults(data);
    } catch (err) {
        showError("Failed to connect to PhishGuard API: " + err.message);
    }
}

function renderResults(data) {
    // Hide loading, show result panel
    document.getElementById("loading-panel").classList.add("hidden");
    const resultPanel = document.getElementById("result-panel");
    resultPanel.classList.remove("hidden");

    // Extract unified fields from response
    const verdict = data.verdict || data.combined_verdict || "Safe";
    const confidence = data.confidence || data.combined_confidence || 1.0;
    const tier = data.tier || "SAFE";
    const urlFlags = data.url_flags || data.url_verdicts || [];
    const urlsScanned = data.urls_scanned || 0;
    const tactics = data.tactics || (data.email_text_verdict && data.email_text_verdict.tactics) || [];

    // ── Verdict text with glow
    const verdictEl = document.getElementById("verdict-value");
    const isPhish = tier === "BLOCK" || tier === "WARNING" ||
        verdict === "Phishing" || verdict === "Likely Phishing" ||
        verdict === "Malicious" || verdict === "Suspicious";

    // Remove old glow classes
    verdictEl.classList.remove("glow-safe", "glow-warning", "glow-danger");

    if (tier === "BLOCK" || verdict === "Malicious" || verdict === "Phishing") {
        verdictEl.textContent = "⚠ Phishing Detected";
        verdictEl.classList.add("glow-danger");
    } else if (tier === "WARNING" || verdict === "Suspicious" || verdict === "Likely Phishing") {
        verdictEl.textContent = "⚡ Suspicious Email";
        verdictEl.classList.add("glow-warning");
    } else {
        verdictEl.textContent = "✓ Email is Safe";
        verdictEl.classList.add("glow-safe");
    }

    // ── Tier badge pill
    const tierBadge = document.getElementById("tier-badge");
    tierBadge.className = "badge"; // reset
    if (tier === "BLOCK") {
        tierBadge.textContent = "BLOCK";
        tierBadge.classList.add("block");
    } else if (tier === "WARNING") {
        tierBadge.textContent = "WARNING";
        tierBadge.classList.add("warning");
    } else if (tier === "SUSPICIOUS") {
        tierBadge.textContent = "SUSPICIOUS";
        tierBadge.classList.add("suspicious");
    } else if (tier === "ERROR") {
        tierBadge.textContent = "ERROR";
        tierBadge.classList.add("error");
    } else {
        tierBadge.textContent = "SAFE";
        tierBadge.classList.add("safe");
    }

    // ── Confidence bar
    const confPct = Math.round(confidence * 100);
    document.getElementById("confidence-pct").textContent = confPct + "%";
    const confFill = document.getElementById("confidence-fill");
    confFill.style.width = confPct + "%";

    if (tier === "BLOCK") confFill.style.background = "var(--danger)";
    else if (tier === "WARNING") confFill.style.background = "var(--warn)";
    else if (tier === "SUSPICIOUS") confFill.style.background = "var(--sus)";
    else confFill.style.background = "var(--safe)";

    // ── Intention and Explanation
    const intentionSection = document.getElementById("intention-section");
    if (data.intention && data.intention !== "Safe" && tier !== "ERROR") {
        document.getElementById("intention-value").textContent = "Threat Category: " + data.intention;
        document.getElementById("explanation-value").textContent = data.explanation || "";
        intentionSection.classList.remove("hidden");
    } else if (data.explanation && tier !== "ERROR") {
        document.getElementById("intention-value").textContent = "";
        document.getElementById("explanation-value").textContent = data.explanation;
        intentionSection.classList.remove("hidden");
    } else {
        intentionSection.classList.add("hidden");
    }

    // ── Detection Vectors (tactics + hidden content)
    renderIndicators(tactics, data);

    // ── Link Analysis (auto-scanned URL verdicts)
    renderUrlVerdicts(urlFlags, urlsScanned);
}

function renderIndicators(tactics, data) {
    const section = document.getElementById("indicators-section");
    const body = document.getElementById("indicators-body");
    const countBadge = document.getElementById("indicators-count");

    body.innerHTML = "";
    let indicatorCount = 0;

    // Adversarial tactics
    if (tactics && tactics.length > 0) {
        tactics.forEach(t => {
            const item = document.createElement("div");
            item.className = "indicator-item";
            item.innerHTML = `
                <span class="indicator-label">Social Engineering</span>
                <span class="indicator-value danger">${t}</span>
            `;
            body.appendChild(item);
            indicatorCount++;
        });
    }

    // Hidden content warnings (from /check-email-full)
    if (data.hidden_content && data.hidden_content.total_threats > 0) {
        const item = document.createElement("div");
        item.className = "indicator-item";
        item.innerHTML = `
            <span class="indicator-label">Hidden Elements</span>
            <span class="indicator-value danger">DETECTED</span>
        `;
        body.appendChild(item);
        indicatorCount++;
    }

    // Adversarial flag
    if (data.adversarial_flag) {
        const item = document.createElement("div");
        item.className = "indicator-item";
        item.innerHTML = `
            <span class="indicator-label">Adversarial Content</span>
            <span class="indicator-value warning">FLAGGED</span>
        `;
        body.appendChild(item);
        indicatorCount++;
    }

    if (indicatorCount > 0) {
        countBadge.textContent = indicatorCount;
        section.classList.remove("hidden");
    }
}

function renderUrlVerdicts(urlFlags, urlsScanned) {
    const section = document.getElementById("url-section");
    const body = document.getElementById("url-body");
    const title = document.getElementById("url-section-title");
    const countBadge = document.getElementById("url-count");

    body.innerHTML = "";
    title.textContent = "Link Analysis";
    countBadge.textContent = urlsScanned;

    // Always show URL section
    section.classList.remove("hidden");

    if (!urlFlags || urlFlags.length === 0) {
        const empty = document.createElement("div");
        empty.className = "url-empty-message";
        empty.textContent = "No URLs found in this email.";
        body.appendChild(empty);
        return;
    }

    urlFlags.forEach(u => {
        const item = document.createElement("div");
        item.className = "url-verdict-item";

        // Determine badge class
        let badgeClass = "safe";
        let badgeText = u.tier || "SAFE";
        if (u.tier === "BLOCK") badgeClass = "block";
        else if (u.tier === "WARNING") badgeClass = "warning";
        else if (u.tier === "SUSPICIOUS") badgeClass = "suspicious";
        else if (u.tier === "ERROR") badgeClass = "error";

        const truncUrl = u.url.length > 45 ? u.url.substring(0, 45) + "…" : u.url;
        const confPct = u.confidence ? Math.round(u.confidence * 100) + "%" : "";

        item.innerHTML = `
            <span class="url-text" title="${u.url}">${truncUrl}</span>
            <span class="url-tier-badge ${badgeClass}">${badgeText} ${confPct}</span>
        `;
        body.appendChild(item);
    });
}

function showError(msg) {
    document.getElementById("loading-panel").classList.add("hidden");
    document.getElementById("result-panel").classList.remove("hidden");

    const verdictEl = document.getElementById("verdict-value");
    verdictEl.textContent = "Connection Error";
    verdictEl.classList.add("glow-danger");

    const tierBadge = document.getElementById("tier-badge");
    tierBadge.textContent = "OFFLINE";
    tierBadge.className = "badge error";

    const errorEl = document.getElementById("error-msg");
    errorEl.textContent = msg;
    errorEl.classList.remove("hidden");
}



async function handleExplain() {
    const explainPanel = document.getElementById("explain-panel");
    const explainContent = document.getElementById("explain-content");

    if (!explainPanel.classList.contains("hidden")) {
        explainPanel.classList.add("hidden");
        return;
    }

    explainContent.innerHTML = "<em>Analyzing email content...</em>";
    explainPanel.classList.remove("hidden");

    const item = Office.context.mailbox.item;
    const subject = item.subject || "";
    const sender = item.sender ? item.sender.emailAddress : "";

    item.body.getAsync(Office.CoercionType.Text, async (result) => {
        if (result.status === Office.AsyncResultStatus.Succeeded) {
            const body = result.value;
            try {
                const response = await fetch(`${API_URL}/api/explain-email`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ sender: sender, subject: subject, body: body })
                });

                if (response.ok) {
                    const data = await response.json();
                    let html = "<ul style='padding-left: 15px; margin: 0;'>";
                    data.explanation.forEach(exp => {
                        html += `<li>${exp}</li>`;
                    });
                    html += "</ul>";
                    explainContent.innerHTML = html;
                } else {
                    explainContent.innerHTML = "<span style='color: var(--danger)'>Error generating explanation.</span>";
                }
            } catch (err) {
                explainContent.innerHTML = "<span style='color: var(--danger)'>Connection error.</span>";
            }
        }
    });
}

async function handleReport() {
    const tierBadge = document.getElementById("tier-badge");
    const confPctEl = document.getElementById("confidence-pct");

    // Read current verdict state from the DOM
    const currentVerdict = tierBadge ? tierBadge.textContent : "Safe";
    const currentConfidence = confPctEl ? parseFloat(confPctEl.textContent) / 100 : 1.0;

    // Get the current email's subject as a proxy identifier
    const item = Office.context.mailbox.item;
    const subject = item.subject || "unknown-email";

    try {
        const payload = {
            url: subject,
            reported_verdict: "false_positive",
            original_system_verdict: currentVerdict === "BLOCK" ? "Phishing"
                : currentVerdict === "WARNING" ? "Suspicious" : "Safe",
            original_confidence: isNaN(currentConfidence) ? 1.0 : currentConfidence,
            user_comment: "Reported via Outlook add-in",
            source: "outlook_addin"
        };

        const response = await fetch(`${API_URL}/api/report`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!response.ok) throw new Error("API returned " + response.status);
        const data = await response.json();

        alert("Report #" + data.report_id.substring(0, 8) + " submitted. This sample will be reviewed to improve detection accuracy.");
    } catch (err) {
        alert("Failed to submit report: " + err.message);
    }
}
