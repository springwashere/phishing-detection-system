/**
 * Main entry point when an email is opened.
 * @param {Object} e Event object from Gmail
 */
function onGmailMessage(e) {
  var messageId = e.gmail.messageId;
  var accessToken = e.gmail.accessToken;
  GmailApp.setCurrentMessageAccessToken(accessToken);
  
  var message = GmailApp.getMessageById(messageId);
  var sender = message.getFrom();
  var subject = message.getSubject();
  var body = message.getPlainBody();
  
  // Extract all URLs from body using regex
  var urlRegex = /(https?:\/\/[^\s]+)/g;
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
    
    // Push payload remotely
    var response = UrlFetchApp.fetch(API_BASE + "/api/check-email", options);
    var data = JSON.parse(response.getContentText());
    
    // Assign mapped data variables natively
    result.verdict = data.verdict || "Safe";
    result.tier = data.tier || "SAFE";
    result.confidence = data.confidence || 1.0;
    result.top_features = data.top_features || {};
    result.url_flags = data.url_flags || [];
    result.messageId = messageId;
    
  } catch (err) {
    result.verdict = "Error";
    result.error = err.toString();
  }

  return buildCard(result);
}

/**
 * Triggered manually by the "Scan Attachments" contextual button.
 */
function scanAttachments(e) {
  var messageId = e.parameters.messageId;
  GmailApp.setCurrentMessageAccessToken(e.messageMetadata.accessToken);
  
  var message = GmailApp.getMessageById(messageId);
  var attachments = message.getAttachments();
  
  if (attachments.length === 0) {
    return CardService.newActionResponseBuilder()
        .setNotification(CardService.newNotification()
            .setText("No attachments found.")
            .setType(CardService.NotificationType.INFO))
        .build();
  }
  
  var scriptProps = PropertiesService.getScriptProperties();
  var API_BASE = scriptProps.getProperty('PHISHGUARD_API_URL') || 'http://localhost:8000';
  
  var resultText = "Scanned " + attachments.length + " attachments.\\n";
  try {
    // Build a multipart/form-data payload with actual file bytes.
    // The backend expects List[UploadFile] = File(...), keyed as "files".
    var boundary = "----PhishGuardBoundary" + Utilities.getUuid();
    var payloadParts = [];
    
    for (var i = 0; i < attachments.length; i++) {
      var att = attachments[i];
      payloadParts.push(
        Utilities.newBlob("--" + boundary + "\r\n"
          + 'Content-Disposition: form-data; name="files"; filename="' + att.getName() + '"\r\n'
          + "Content-Type: " + (att.getContentType() || "application/octet-stream") + "\r\n\r\n")
          .getBytes()
      );
      payloadParts.push(att.getBytes());
      payloadParts.push(Utilities.newBlob("\r\n").getBytes());
    }
    payloadParts.push(Utilities.newBlob("--" + boundary + "--\r\n").getBytes());
    
    // Flatten all byte arrays into a single blob
    var flatBytes = [];
    for (var j = 0; j < payloadParts.length; j++) {
      flatBytes = flatBytes.concat(payloadParts[j]);
    }
    
    var options = {
      method: "post",
      contentType: "multipart/form-data; boundary=" + boundary,
      headers: {
        "ngrok-skip-browser-warning": "true"
      },
      payload: flatBytes,
      muteHttpExceptions: true
    };
    
    var response = UrlFetchApp.fetch(API_BASE + "/api/check-attachment-batch", options);
    var data = JSON.parse(response.getContentText());
    
    if (data.flagged && data.flagged.length > 0) {
      resultText = "⚠️ " + data.flagged.length + " attachments flagged as dangerous!";
    } else {
      resultText = "✅ All attachments appear safe.";
    }
  } catch(err) {
      resultText = "Error scanning attachments: " + err.toString();
  }
  
  return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification()
          .setText(resultText)
          .setType(CardService.NotificationType.INFO))
      .build();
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
