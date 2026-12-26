function onGmailMessage(e) {
  try {
    var messageId = e.gmail.messageId;
    var accessToken = e.gmail.accessToken;
    GmailApp.setCurrentMessageAccessToken(accessToken);
    
    var message = GmailApp.getMessageById(messageId);
    var sender = (message.getFrom() || "").toString();
    var subject = (message.getSubject() || "").toString();
    // getPlainBody() can return null for HTML-only emails
    var body = (message.getPlainBody() || message.getBody() || "").toString();
    
    // Truncate body to prevent timeouts on very large emails
    if (body.length > 10000) {
      body = body.substring(0, 10000);
    }
    
    // Extract all URLs from body using regex
    var urlRegex = /(https?:\/\/[^\s<>"']+)/g;
    var urls = body.match(urlRegex) || [];
    
    // Strip trailing punctuation from extracted URLs
    urls = urls.map(function(url) {
      return url.replace(/[.,;!"'()]+$/, '');
    });
    
    // deduplicate safely
    urls = urls.filter(function(item, pos) {
      return urls.indexOf(item) === pos;
    });

    // Get dynamic backend API mapping securely via Properties Service
    var scriptProps = PropertiesService.getScriptProperties();
    var API_BASE = scriptProps.getProperty('PHISHGUARD_API_URL') || 'http://localhost:8000';

    var payload = {
      sender: sender,
      subject: subject,
      body: body,
      urls: urls
    };
    
    var result = {
      verdict: "Safe",
      confidence: 1.0,
      tier: "SAFE",
      top_features: {},
      url_flags: [],
      urls_scanned: 0,
      adversarial_flag: false,
      tactics: [],
      messageId: messageId
    };

    try {
      var options = {
        method: "post",
        contentType: "application/json",
        headers: {
          "ngrok-skip-browser-warning": "true"
        },
        payload: JSON.stringify(payload),
        muteHttpExceptions: true
      };
      
      var response = UrlFetchApp.fetch(API_BASE + "/api/check-email", options);
      var responseCode = response.getResponseCode();
      var responseText = response.getContentText();
      
      if (responseCode === 200) {
        var data = JSON.parse(responseText);
        result.verdict = data.verdict || "Safe";
        result.tier = data.tier || "SAFE";
        result.confidence = (typeof data.confidence === "number") ? data.confidence : 1.0;
        result.top_features = data.top_features || {};
        result.url_flags = data.url_flags || [];
        result.urls_scanned = data.urls_scanned || 0;
        result.adversarial_flag = data.adversarial_flag || false;
        result.tactics = data.tactics || [];
        result.messageId = messageId;
      } else {
        result.verdict = "Error";
        result.tier = "ERROR";
        result.confidence = 0.0;
        result.error = "HTTP " + responseCode + ": " + responseText.substring(0, 200);
      }
    } catch (fetchErr) {
      result.verdict = "Error";
      result.tier = "ERROR";
      result.confidence = 0.0;
      result.error = fetchErr.toString();
    }

    return buildCard(result);
    
  } catch (outerErr) {
    // Absolute last resort — always return a card, never leave the user hanging
    var errorCard = CardService.newCardBuilder();
    errorCard.setHeader(CardService.newCardHeader()
        .setTitle("PhishGuard")
        .setSubtitle("Analysis Error"));
    var sec = CardService.newCardSection();
    sec.addWidget(CardService.newTextParagraph()
        .setText("Error: " + outerErr.toString()));
    errorCard.addSection(sec);
    return errorCard.build();
  }
}



/**
 * Triggered manually via Reporting hooks.
 * Sends user feedback to /api/report (enters quarantine buffer).
 */
function reportFalsePositive(e) {
  var url = (e.parameters && e.parameters.url) || "";
  var verdict = (e.parameters && e.parameters.verdict) || "Safe";
  var confidence = parseFloat((e.parameters && e.parameters.confidence) || "1.0");

  var scriptProps = PropertiesService.getScriptProperties();
  var API_BASE = scriptProps.getProperty('PHISHGUARD_API_URL') || 'http://localhost:8000';

  var notificationText = "Report sent. Our core models will adapt in 24 hours. Thank you!";

  try {
    var payload = {
      url: url,
      reported_verdict: "false_positive",
      original_system_verdict: verdict,
      original_confidence: confidence,
      user_comment: "Reported via Gmail add-in",
      source: "gmail_addin"
    };

    var options = {
      method: "post",
      contentType: "application/json",
      headers: {
        "ngrok-skip-browser-warning": "true"
      },
      payload: JSON.stringify(payload),
      muteHttpExceptions: true
    };

    var response = UrlFetchApp.fetch(API_BASE + "/api/report", options);
    var data = JSON.parse(response.getContentText());

    if (data.report_id) {
      notificationText = "Report #" + data.report_id.substring(0, 8) + " submitted. Thank you!";
    }
  } catch (err) {
    notificationText = "Failed to submit report: " + err.toString();
  }

  return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
          .setText(notificationText)
          .setType(CardService.NotificationType.INFO))
      .build();
}

function explainEmail(e) {
  var messageId = e.parameters.messageId;
  GmailApp.setCurrentMessageAccessToken(e.messageMetadata.accessToken);
  var message = GmailApp.getMessageById(messageId);
  
  var sender = (message.getFrom() || "").toString();
  var subject = (message.getSubject() || "").toString();
  var body = (message.getPlainBody() || message.getBody() || "").toString();
  
  var scriptProps = PropertiesService.getScriptProperties();
  var API_BASE = scriptProps.getProperty('PHISHGUARD_API_URL') || 'http://localhost:8000';
  
  var card = CardService.newCardBuilder();
  card.setHeader(CardService.newCardHeader().setTitle("Analysis Explanation"));
  
  try {
    var payload = { sender: sender, subject: subject, body: body };
    var options = {
      method: "post",
      contentType: "application/json",
      headers: { "ngrok-skip-browser-warning": "true" },
      payload: JSON.stringify(payload),
      muteHttpExceptions: true
    };
    
    var response = UrlFetchApp.fetch(API_BASE + "/api/explain-email", options);
    var data = JSON.parse(response.getContentText());
    
    var sec = CardService.newCardSection();
    if (data.explanation && data.explanation.length > 0) {
      for (var i = 0; i < data.explanation.length; i++) {
        sec.addWidget(CardService.newTextParagraph().setText("• " + data.explanation[i]));
      }
    } else {
      sec.addWidget(CardService.newTextParagraph().setText("No explanation available."));
    }
    card.addSection(sec);
    
  } catch(err) {
    var sec = CardService.newCardSection();
    sec.addWidget(CardService.newTextParagraph().setText("Error: " + err.toString()));
    card.addSection(sec);
  }
  
  return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().pushCard(card.build()))
      .build();
}
