/**
 * Builds the Gmail Card UI matching the PhishGuard browser extension's layout.
 * 
 * Layout mirrors the extension popup:
 *   1. Header (verdict + tier badge)
 *   2. Confidence bar (% display)
 *   3. Detection Vectors (adversarial tactics)
 *   4. Link Analysis (per-URL verdicts)
 *   5. Action buttons (Scan Attachments, Report)
 * 
 * @param {Object} result Preformatted verdict dictionary structure.
 */
function buildCard(result) {
  var builder = CardService.newCardBuilder();
  
  // Determine threat level
  var isPhishing = (result.verdict === "Phishing" || result.verdict === "Likely Phishing" ||
                    result.tier === "BLOCK" || result.tier === "WARNING");
  
  // ── Header: Matches extension verdict display ──
  var headerTitle = "Security Analysis";
  var headerSubtitle = "Email Protection";
  
  if (result.verdict === "Error") {
    headerTitle = "⚠ Connection Error";
    headerSubtitle = "API unreachable — scanning disabled";
  }
  
  var header = CardService.newCardHeader()
      .setTitle(headerTitle)
      .setSubtitle(headerSubtitle);
  builder.setHeader(header);

  // ── Section 1: Verdict + Confidence (matches extension result panel) ──
  var verdictSection = CardService.newCardSection();

  // Verdict text (like the extension's large verdict value)
  var verdictIcon = isPhishing ? "⚠" : "✓";
  var verdictLabel = isPhishing ? "Phishing Detected" : "Email is Safe";
  if (result.verdict === "Error") {
    verdictIcon = "⚡";
    verdictLabel = "Analysis Failed";
  }

  var headerColor = "#22c55e"; // --safe
  if (result.tier === "BLOCK")        headerColor = "#ef4444"; // --danger
  else if (result.tier === "WARNING") headerColor = "#ea580c"; // --warn
  else if (result.tier === "SUSPICIOUS") headerColor = "#f59e0b"; // --sus
  else if (result.tier === "ERROR")   headerColor = "#94a3b8"; // --text-muted
  
  verdictSection.addWidget(
    CardService.newDecoratedText()
      .setTopLabel("Verdict")
      .setText("<b><font color='" + headerColor + "'>" + verdictIcon + " " + verdictLabel + "</font></b>")
  );

  // Tier badge (like the extension's pill badge)
  var tierLabel = result.tier || "SAFE";
  verdictSection.addWidget(
    CardService.newDecoratedText()
      .setTopLabel("Tier")
      .setText("<b><font color='" + headerColor + "'>" + tierLabel + "</font></b>")
  );

  // Confidence (like the extension's progress bar %)
  var confidenceText = (result.confidence * 100).toFixed(1) + "%";
  verdictSection.addWidget(
    CardService.newDecoratedText()
      .setTopLabel("Confidence")
      .setText(confidenceText)
  );

  if (result.error) {
    verdictSection.addWidget(
      CardService.newTextParagraph()
        .setText("<font color='#ef4444'>" + result.error + "</font>")
    );
  }

  // Intention and Explanation
  if (result.intention && result.intention !== "Safe" && result.tier !== "ERROR") {
    verdictSection.addWidget(
      CardService.newDecoratedText()
        .setTopLabel("Threat Category")
        .setText("<b>" + result.intention + "</b>")
    );
  }
  
  if (result.explanation && result.tier !== "ERROR") {
    verdictSection.addWidget(
      CardService.newTextParagraph()
        .setText("<i>" + result.explanation + "</i>")
    );
  }

  builder.addSection(verdictSection);

  // ── Section 2: Detection Vectors (adversarial tactics) ──
  var hasTactics = result.top_features && result.top_features.Adversarial_Threat_Score > 0;
  var hasAdversarial = result.adversarial_flag;
  
  if (hasTactics || hasAdversarial) {
    var detectSection = CardService.newCardSection()
        .setHeader("Detection Vectors");

    if (result.tactics && result.tactics.length > 0) {
      for (var t = 0; t < result.tactics.length; t++) {
        detectSection.addWidget(
          CardService.newDecoratedText()
            .setTopLabel("Social Engineering")
            .setText("<font color='#ef4444'>" + result.tactics[t] + "</font>")
        );
      }
    }

    if (hasAdversarial) {
      detectSection.addWidget(
        CardService.newDecoratedText()
          .setTopLabel("Adversarial Content")
          .setText("<font color='#ea580c'>FLAGGED</font>")
      );
    }

    builder.addSection(detectSection);
  }

  // ── Section 3: Link Analysis (matches extension URL verdicts) ──
  if (result.url_flags && result.url_flags.length > 0) {
    var urlSectionTitle = "Link Analysis (" + result.url_flags.length + " scanned)";
    var urlSection = CardService.newCardSection().setHeader(urlSectionTitle);
    
    for (var i = 0; i < result.url_flags.length; i++) {
      var item = result.url_flags[i];
      
      // Color-coded per-URL verdict matching extension badge colors
      var urlColor = "#22c55e"; // --safe (green)
      if (item.verdict === "Phishing" || item.tier === "BLOCK") {
        urlColor = "#ef4444"; // --danger (red)
      } else if (item.tier === "WARNING") {
        urlColor = "#ea580c"; // --warn (orange)
      } else if (item.tier === "SUSPICIOUS") {
        urlColor = "#f59e0b"; // --sus (amber)
      }
      
      var urlFormat = item.url;
      if (urlFormat.length > 45) { urlFormat = urlFormat.substring(0, 45) + "..."; }
      
      var confText = item.confidence ? " " + (item.confidence * 100).toFixed(0) + "%" : "";
      
      var urlW = CardService.newDecoratedText()
          .setTopLabel(urlFormat)
          .setText("<b><font color='" + urlColor + "'>" + (item.tier || item.verdict) + "</font></b>" + confText);
      urlSection.addWidget(urlW);
    }
    builder.addSection(urlSection);
  } else {
    var noUrlSection = CardService.newCardSection().setHeader("Link Analysis");
    noUrlSection.addWidget(
      CardService.newTextParagraph().setText("No URLs found in this email.")
    );
    builder.addSection(noUrlSection);
  }

  // ── Section 4: Action Buttons (matches extension action row) ──
  var actionSection = CardService.newCardSection();
  var btnSet = CardService.newButtonSet();
  

  
  // Explain Why button
  var explainAction = CardService.newAction()
      .setFunctionName("explainEmail")
      .setParameters({messageId: result.messageId || ""});
      
  var explainBtn = CardService.newTextButton()
      .setText("💡 Explain Why")
      .setOnClickAction(explainAction);
  btnSet.addButton(explainBtn);
  
  // Report False Positive button (like extension's Report)
  var reportUrl = "";
  if (result.url_flags && result.url_flags.length > 0) {
    reportUrl = result.url_flags[0].url || "";
  }
  var fpAction = CardService.newAction()
      .setFunctionName("reportFalsePositive")
      .setParameters({
        url: reportUrl,
        verdict: result.verdict || "Safe",
        confidence: String(result.confidence || 1.0)
      });
      
  var fpBtn = CardService.newTextButton()
      .setText("📝 Report False Positive")
      .setOnClickAction(fpAction);
  btnSet.addButton(fpBtn);
  
  actionSection.addWidget(btnSet);
  builder.addSection(actionSection);

  return builder.build();
}
