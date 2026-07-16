(function () {
  const auth = window.CSAuth;
  const scanner = window.CSScanner;
  const fraud = window.CSFraud;
  const charts = window.CSCharts;
  const api = window.CSApi;
  const storage = window.CSStorage;

  function getStatus(score) {
    if (score >= 70) return { label: 'Dangerous', className: 'dangerous' };
    if (score >= 35) return { label: 'Suspicious', className: 'suspicious' };
    return { label: 'Safe', className: 'safe' };
  }

  function delay(ms) {
    return new Promise((resolve) => window.setTimeout(resolve, ms));
  }

  let resetTimerHandle = null;

  function setButtonLoading(button, isLoading, workingLabel) {
    if (!button) return;
    if (isLoading) {
      if (!button.dataset.originalLabel) button.dataset.originalLabel = button.textContent;
      button.disabled = true;
      button.classList.add('is-loading');
      button.textContent = workingLabel || 'Scanning';
      return;
    }
    button.disabled = false;
    button.classList.remove('is-loading');
    button.textContent = button.dataset.originalLabel || button.textContent;
  }

  function formatCountdown(ms) {
    const totalSeconds = Math.max(0, Math.floor(ms / 1000));
    const minutes = String(Math.floor(totalSeconds / 60)).padStart(2, '0');
    const seconds = String(totalSeconds % 60).padStart(2, '0');
    return `${minutes}:${seconds}`;
  }

  function startResetCountdown(expiresAt) {
    const timerNode = document.getElementById('resetCountdown');
    if (!timerNode || !expiresAt) return;
    if (resetTimerHandle) {
      window.clearInterval(resetTimerHandle);
      resetTimerHandle = null;
    }

    const tick = () => {
      const remaining = new Date(expiresAt).getTime() - Date.now();
      if (remaining <= 0) {
        timerNode.textContent = '00:00';
        window.clearInterval(resetTimerHandle);
        resetTimerHandle = null;
        return;
      }
      timerNode.textContent = formatCountdown(remaining);
    };

    tick();
    resetTimerHandle = window.setInterval(tick, 1000);
  }

  function getAuthenticityLabel(result) {
    if (!result) return '';
    if (result.authenticity) return result.authenticity;
    if (result.type === 'website' || result.type === 'payment' || result.type === 'email-fraud') {
      return result.status && result.status.label === 'Safe' ? 'Likely Safe' : 'Possibly Fake';
    }
    return '';
  }

  function applyComboEscalation(score, issues, suggestions, labels, contextLabel) {
    const comboSignals = labels.filter(Boolean);
    if (comboSignals.length >= 4) {
      score += 28;
      issues.push(`Multiple high-risk ${contextLabel} scam traits were detected together, which sharply increases fraud confidence.`);
      suggestions.push('Treat this combined signal pattern as a likely fraud attempt and stop interacting immediately.');
    } else if (comboSignals.length >= 3) {
      score += 18;
      issues.push(`Several ${contextLabel} scam traits were detected together, which raises the fraud risk significantly.`);
      suggestions.push('Because several scam indicators appeared together, verify this only through official channels you open yourself.');
    }
    return { score, comboSignals };
  }

  function getComboSignals(result) {
    if (Array.isArray(result.comboSignals) && result.comboSignals.length) {
      return result.comboSignals;
    }
    const issueText = (result.issues || []).join(' ').toLowerCase();
    const inferred = [
      /lottery|winner|won|jackpot|prize|reward|gift|withdraw/.test(issueText) ? 'Prize Bait' : '',
      /account details|bank details|payment details|payout details/.test(issueText) ? 'Payout Details Request' : '',
      /otp|pin|cvv|password|credential/.test(issueText) ? 'Credential Request' : '',
      /link|redirect|shortened|malformed|phishing|sender|domain/.test(issueText) ? 'Deceptive Route' : '',
      /urgent|panic|blocked|suspended|expired|warning/.test(issueText) ? 'Urgency Pressure' : '',
      /attachment|download|apk|remote-access|screen|device access/.test(issueText) ? 'Device Risk' : '',
      /kyc|aadhaar|pan/.test(issueText) ? 'KYC Request' : ''
    ].filter(Boolean);
    return [...new Set(inferred)];
  }

  function buildComboBadge(result) {
    const comboSignals = getComboSignals(result);
    if (comboSignals.length < 3) return '';
    return `
      <div class="combo-banner ${comboSignals.length >= 4 ? 'dangerous' : 'suspicious'}">
        <span class="status-pill ${comboSignals.length >= 4 ? 'dangerous' : 'suspicious'}">High-Risk Combo</span>
        <p>${auth.escapeHtml(comboSignals.slice(0, 4).join(' • '))}</p>
      </div>
    `;
  }

  function buildSignalSummary(result) {
    const issueText = (result.issues || []).join(' ').toLowerCase();
    const signals = [];
    const comboSignals = getComboSignals(result);

    if (comboSignals.length >= 3) {
      signals.push({ label: comboSignals.length >= 4 ? 'Critical Combo' : 'High-Risk Combo', className: 'dangerous' });
    }

    if (/otp|pin|password|credential|verify identity|cvv|card number/.test(issueText)) {
      signals.push({ label: 'Credential Theft', className: 'dangerous' });
    }
    if (/invoice phishing|invoice-phishing|billing pressure|attached pdf|payment-link workflow|invoice or billing language/.test(issueText)) {
      signals.push({ label: 'Invoice Phishing', className: 'dangerous' });
    }
    if (/billing phish pattern|business-process bait|business or security authority|modified domain pattern/.test(issueText)) {
      signals.push({ label: 'Business Email Scam', className: 'dangerous' });
    }
    if (/hdfc|icici|sbi|axis|kotak|pnb|yesbank|idfc|bank phishing|secure login|kyc expired/.test(issueText)) {
      signals.push({ label: 'Bank Phishing', className: 'dangerous' });
    }
    if (/support channels|customer care|helpline|whatsapp|telegram|call now|support impersonation/.test(issueText)) {
      signals.push({ label: 'Support Scam', className: 'suspicious' });
    }
    if (/urgent|panic|warning|blocked|expired|suspended|immediately/.test(issueText)) {
      signals.push({ label: 'Urgency Pressure', className: 'suspicious' });
    }
    if (/link|redirect|domain|sender|spoof|phishing|hostname|punycode|query/.test(issueText)) {
      signals.push({ label: 'Deceptive Route', className: 'suspicious' });
    }
    if (/remote-access|screen|attachment|download|apk|macro/.test(issueText)) {
      signals.push({ label: 'Device Risk', className: 'dangerous' });
    }
    if (/predictable|sequence|repeated|date|keyboard|breached/.test(issueText)) {
      signals.push({ label: 'Weak Secret Pattern', className: 'suspicious' });
    }

    if (!signals.length) {
      signals.push({ label: 'Low Structural Risk', className: 'safe' });
    }

    return `
      <div class="signal-summary">
        ${signals.slice(0, 4).map((signal) => `<span class="status-pill ${signal.className}">${auth.escapeHtml(signal.label)}</span>`).join('')}
      </div>
    `;
  }

  function buildConfidenceMeter(result) {
    let confidenceValue = 72;
    let confidenceLabel = 'Rule-based confidence';
    if (result.confidence) {
      if (/higher/i.test(result.confidence)) confidenceValue = 84;
      if (/limited/i.test(result.confidence)) confidenceValue = 48;
      confidenceLabel = result.confidence;
    } else if (result.score >= 70) {
      confidenceValue = 82;
      confidenceLabel = 'High confidence in triggered fraud patterns';
    } else if (result.score >= 35) {
      confidenceValue = 68;
      confidenceLabel = 'Moderate confidence in suspicious cues';
    } else {
      confidenceValue = 58;
      confidenceLabel = 'Lower confidence due to fewer risk indicators';
    }

    const riskValue = Math.max(0, Math.min(100, result.score || 0));
    return `
      <div class="meter-grid">
        <article class="meter-card">
          <div class="meter-head">
            <span>Risk Intensity</span>
            <strong>${riskValue}%</strong>
          </div>
          <div class="meter-track"><span class="meter-fill risk" style="width:${riskValue}%"></span></div>
        </article>
        <article class="meter-card">
          <div class="meter-head">
            <span>Detection Confidence</span>
            <strong>${confidenceValue}%</strong>
          </div>
          <div class="meter-track"><span class="meter-fill confidence" style="width:${confidenceValue}%"></span></div>
          <small>${auth.escapeHtml(confidenceLabel)}</small>
        </article>
      </div>
    `;
  }

  function buildTrendLibrary(result) {
    const issueText = (result.issues || []).join(' ').toLowerCase();
    const trends = [];

    function addTrend(label, detail, className) {
      if (trends.some((item) => item.label === label)) return;
      trends.push({ label, detail, className });
    }

    if (/lottery|winner|won|jackpot|prize|reward|gift card|cash prize/.test(issueText)) {
      addTrend('Lottery Bait', 'Winning-language or reward promises were detected, which are common in scam lures.', 'dangerous');
    }
    if (/by mistake|wrong transfer|reverse-payment|reverse payment|return amount|refund back|accidental-transfer|accidental transfer/.test(issueText)) {
      addTrend('Reversal Scam', 'This matches the “money sent by mistake” trick used to pressure users into sending money back.', 'dangerous');
    }
    if (/processing fee|registration fee|token amount|service charge|unlock fee/.test(issueText)) {
      addTrend('Advance Fee Fraud', 'The content asks for a fee before money, access, or rewards are released.', 'dangerous');
    }
    if (/urgent|panic|blocked|suspended|expired|warning|immediately|force quick action|pressure/.test(issueText)) {
      addTrend('Urgency Pressure', 'The message creates panic or time pressure to reduce careful thinking.', 'suspicious');
    }
    if (/spoof|sender|free email domain|domain|hostname|punycode|lookalike|unverified domain/.test(issueText)) {
      addTrend('Spoofed Identity', 'The detector found signs of fake sender or fake domain identity patterns.', 'suspicious');
    }
    if (/link|redirect|query|shortened|payment link|non-secure link|phishing/.test(issueText)) {
      addTrend('Deceptive Link Flow', 'Suspicious link, redirect, or shortened-link behavior was detected.', 'suspicious');
    }
    if (/credential|otp|pin|cvv|card number|password|secret financial credentials/.test(issueText)) {
      addTrend('Credential Theft', 'The content appears to be trying to collect secrets such as passwords, OTPs, or payment credentials.', 'dangerous');
    }
    if (/remote-access|screen|attachment|download|apk|macro|device access/.test(issueText)) {
      addTrend('Device Takeover Risk', 'The detector found patterns linked to remote-access fraud or malware delivery.', 'dangerous');
    }
    if (/task|job|investment|double money|earn daily|recharge task/.test(issueText)) {
      addTrend('Task Or Investment Scam', 'The content matches patterns used in job-task or fake investment scam campaigns.', 'dangerous');
    }
    if (/parcel|delivery|courier|shipment|customs charge|track package/.test(issueText)) {
      addTrend('Parcel Fee Scam', 'The content matches parcel, courier, or delivery bait often used to push fake fee or login pages.', 'suspicious');
    }
    if (/invoice phishing|invoice-phishing|billing pressure|attached pdf|payment-link workflow|invoice or billing language/.test(issueText)) {
      addTrend('Invoice Phishing', 'The detector found overdue invoice pressure, attachment bait, or payment-link tactics commonly used in billing phishing emails.', 'dangerous');
    }
    if (/billing phish pattern|business-process bait|business or security authority|payment-link workflow|invoice-phishing|modified domain pattern/.test(issueText)) {
      addTrend('Business Email Scam', 'The detector found signs of business-process impersonation such as fake billing, payment, or account-operation emails.', 'dangerous');
    }
    if (/hdfc|icici|sbi|axis|kotak|pnb|yesbank|idfc|bank phishing|fake bank|secure login|wallet blocked|kyc expired/.test(issueText)) {
      addTrend('Bank Phishing', 'The detector found bank-brand impersonation, secure-login bait, or KYC-style pressure often used in banking phishing campaigns.', 'dangerous');
    }
    if (/kyc|aadhaar|pan card|identity-document|verify pan/.test(issueText)) {
      addTrend('KYC Document Scam', 'The detector found identity or KYC-update language often abused in wallet, bank, and payout scams.', 'dangerous');
    }
    if (/predictable|sequence|repeated|calendar|location|phone-number|email-style|weak pattern|common predictable/.test(issueText)) {
      addTrend('Weak Password Pattern', 'The password matches patterns commonly guessed or found in breach lists.', 'suspicious');
    }
    if (/invoice|document|attachment|delivery|review document|invoice bait/.test(issueText)) {
      addTrend('Document Bait', 'The detector found invoice, document, or delivery-style bait often used in phishing emails and fake sites.', 'suspicious');
    }
    if (/support channels|customer care|helpline|whatsapp|telegram|call now/.test(issueText)) {
      addTrend('Fake Support Escalation', 'The content pushes you toward unofficial support channels often used in scams.', 'suspicious');
    }
    if (/remote-access|screen|anydesk|teamviewer|rustdesk|quicksupport|apk/.test(issueText)) {
      addTrend('Remote Access Scam', 'The content matches app-download or screen-control patterns used in takeover scams.', 'dangerous');
    }

    if (!trends.length) {
      addTrend('Low Trend Match', 'No strong known fraud trend was matched beyond general structural analysis.', 'safe');
    }

    return `
      <section class="trend-library">
        <div class="card-head">
          <div>
            <h3>Fraud Trend Library</h3>
            <p class="chart-subtitle">Matched patterns from current scam behavior, weak-secret patterns, and phishing-style tactics.</p>
          </div>
          <span class="chart-badge">Threat DNA</span>
        </div>
        <div class="category-badge-row">
          ${trends.slice(0, 4).map((trend) => `<span class="trend-category-badge ${trend.className}">${auth.escapeHtml(trend.label)}</span>`).join('')}
        </div>
        <div class="trend-library-grid">
          ${trends.slice(0, 6).map((trend) => `
            <article class="trend-chip-card ${trend.className}">
              <span class="status-pill ${trend.className}">${auth.escapeHtml(trend.label)}</span>
              <p>${auth.escapeHtml(trend.detail)}</p>
            </article>
          `).join('')}
        </div>
      </section>
    `;
  }

  function getMatchedKeywords(result) {
    const source = `${result.target || ''} ${result.summary || ''} ${(result.issues || []).join(' ')}`.toLowerCase();
    const keywordGroups = [
      { label: 'lottery', className: 'dangerous' },
      { label: 'winner', className: 'dangerous' },
      { label: 'won', className: 'dangerous' },
      { label: 'jackpot', className: 'dangerous' },
      { label: 'prize', className: 'dangerous' },
      { label: 'reward', className: 'dangerous' },
      { label: 'gift', className: 'dangerous' },
      { label: 'claim', className: 'dangerous' },
      { label: 'withdraw', className: 'dangerous' },
      { label: 'processing fee', className: 'dangerous' },
      { label: 'registration fee', className: 'dangerous' },
      { label: 'by mistake', className: 'dangerous' },
      { label: 'wrong transfer', className: 'dangerous' },
      { label: 'reverse payment', className: 'dangerous' },
      { label: 'return amount', className: 'dangerous' },
      { label: 'account details', className: 'dangerous' },
      { label: 'bank details', className: 'dangerous' },
      { label: 'payment details', className: 'dangerous' },
      { label: 'card details', className: 'dangerous' },
      { label: 'otp', className: 'dangerous' },
      { label: 'pin', className: 'dangerous' },
      { label: 'cvv', className: 'dangerous' },
      { label: 'password', className: 'dangerous' },
      { label: 'invoice', className: 'dangerous' },
      { label: 'billing', className: 'dangerous' },
      { label: 'attached pdf', className: 'dangerous' },
      { label: 'payment link', className: 'dangerous' },
      { label: 'late fees', className: 'suspicious' },
      { label: 'overdue', className: 'suspicious' },
      { label: 'quickbooks', className: 'suspicious' },
      { label: 'paypal', className: 'suspicious' },
      { label: 'stripe', className: 'suspicious' },
      { label: 'adobe', className: 'suspicious' },
      { label: 'docusign', className: 'suspicious' },
      { label: 'intuit', className: 'suspicious' },
      { label: 'hdfc', className: 'suspicious' },
      { label: 'icici', className: 'suspicious' },
      { label: 'sbi', className: 'suspicious' },
      { label: 'axis', className: 'suspicious' },
      { label: 'kotak', className: 'suspicious' },
      { label: 'pnb', className: 'suspicious' },
      { label: 'yesbank', className: 'suspicious' },
      { label: 'idfc', className: 'suspicious' },
      { label: 'kyc', className: 'dangerous' },
      { label: 'aadhaar', className: 'dangerous' },
      { label: 'pan', className: 'dangerous' },
      { label: 'apk', className: 'dangerous' },
      { label: 'anydesk', className: 'dangerous' },
      { label: 'teamviewer', className: 'dangerous' },
      { label: 'whatsapp', className: 'suspicious' },
      { label: 'telegram', className: 'suspicious' },
      { label: 'customer care', className: 'suspicious' },
      { label: 'helpline', className: 'suspicious' },
      { label: 'invoice', className: 'suspicious' },
      { label: 'document', className: 'suspicious' },
      { label: 'attachment', className: 'suspicious' },
      { label: 'parcel', className: 'suspicious' },
      { label: 'delivery', className: 'suspicious' },
      { label: 'courier', className: 'suspicious' },
      { label: 'login', className: 'suspicious' },
      { label: 'verify', className: 'suspicious' },
      { label: 'security alert', className: 'suspicious' },
      { label: 'account blocked', className: 'suspicious' },
      { label: 'wallet blocked', className: 'suspicious' }
    ];
    return keywordGroups.filter((item) => source.includes(item.label)).slice(0, 12);
  }

  function buildMatchedKeywords(result) {
    const matched = getMatchedKeywords(result);
    if (!matched.length) {
      return `
        <section class="keyword-panel">
          <div class="card-head">
            <div>
              <h3>Matched Keywords</h3>
              <p class="chart-subtitle">Keywords and phrases that directly influenced the rule-based score.</p>
            </div>
            <span class="chart-badge">Trigger Map</span>
          </div>
          <p class="muted">No explicit high-risk trigger keywords were matched. The score came mainly from structural patterns.</p>
        </section>
      `;
    }
    return `
      <section class="keyword-panel">
        <div class="card-head">
          <div>
            <h3>Matched Keywords</h3>
            <p class="chart-subtitle">Keywords and phrases that directly influenced the rule-based score.</p>
          </div>
          <span class="chart-badge">Trigger Map</span>
        </div>
        <div class="keyword-chip-row">
          ${matched.map((keyword) => `<span class="keyword-chip ${keyword.className}">${auth.escapeHtml(keyword.label)}</span>`).join('')}
        </div>
      </section>
    `;
  }

  function getRecommendedActions(result) {
    const issueText = (result.issues || []).join(' ').toLowerCase();
    const actions = [];

    function addAction(title, text, className) {
      if (actions.some((item) => item.title === title)) return;
      actions.push({ title, text, className });
    }

    if (result.score >= 70) {
      addAction('Stop Interaction', 'Do not click, log in, pay, download, or share anything through this target until it is independently verified.', 'dangerous');
    }
    if (/otp|pin|cvv|password|credential|bank details|account details|payment details/.test(issueText)) {
      addAction('Protect Secrets', 'Do not share OTPs, PINs, passwords, bank details, or recovery codes. Legitimate services should not ask for them in this way.', 'dangerous');
    }
    if (/whatsapp|telegram|customer care|helpline|support/.test(issueText)) {
      addAction('Use Official Channels', 'Ignore numbers or chat handles in the message. Open the brand’s official website or app yourself and contact support from there.', 'suspicious');
    }
    if (/remote-access|screen|apk|anydesk|teamviewer|rustdesk|quicksupport/.test(issueText)) {
      addAction('Avoid Device Access', 'Do not install apps, share your screen, or give remote access. Those actions can lead directly to account takeover.', 'dangerous');
    }
    if (/lottery|reward|prize|gift|claim|withdraw/.test(issueText)) {
      addAction('Treat As Prize Scam', 'Do not pay fees or provide account details to release winnings. Real payouts do not require upfront verification through suspicious links.', 'dangerous');
    }
    if (/parcel|delivery|courier|shipment|invoice|document|attachment/.test(issueText)) {
      addAction('Verify Offline', 'Open the courier, merchant, or company website manually instead of using links inside the message.', 'suspicious');
    }
    if (/weak password|predictable|sequence|repeated|breached|phone-number|email-style/.test(issueText) || result.type === 'password-test') {
      addAction('Replace Password', 'Create a new unique password with a password manager and avoid names, dates, phone numbers, or common words.', 'suspicious');
    }

    if (!actions.length) {
      addAction('Review Carefully', 'This result is lower risk, but you should still verify the source manually before trusting it.', 'safe');
    }

    return actions;
  }

  function buildRecommendedAction(result) {
    const actions = getRecommendedActions(result);
    return `
      <section class="action-panel">
        <div class="card-head">
          <div>
            <h3>Recommended Action</h3>
            <p class="chart-subtitle">Immediate next steps based on the exact fraud or weakness signals detected.</p>
          </div>
          <span class="chart-badge">Action Plan</span>
        </div>
        <div class="action-list">
          ${actions.slice(0, 4).map((action) => `
            <article class="action-card ${action.className}">
              <strong>${auth.escapeHtml(action.title)}</strong>
              <p>${auth.escapeHtml(action.text)}</p>
            </article>
          `).join('')}
        </div>
      </section>
    `;
  }

  function buildReportMarkup(result) {
    const matched = getMatchedKeywords(result);
    const actions = getRecommendedActions(result);
    const issuesMarkup = result.issues?.length
      ? `<ul>${result.issues.map((item) => `<li>${auth.escapeHtml(item)}</li>`).join('')}</ul>`
      : '<p class="muted">No major issues found.</p>';
    const suggestionsMarkup = result.suggestions?.length
      ? `<ul>${result.suggestions.map((item) => `<li>${auth.escapeHtml(item)}</li>`).join('')}</ul>`
      : '<p class="muted">No suggestions available.</p>';

    return `
      <span class="status-pill ${result.status.className}">${result.status.label}</span>
      <div class="result-grid">
        <article><span>Feature</span><strong>${auth.escapeHtml(result.featureLabel || result.type || 'Security Check')}</strong></article>
        <article><span>Score</span><strong>${result.score}/100</strong></article>
        <article><span>Target</span><strong>${auth.escapeHtml(result.target || result.summary || 'Saved result')}</strong></article>
      </div>
      <div class="note">Generated from your latest saved security result on ${auth.escapeHtml(auth.formatDate(result.createdAt, true))}.</div>
      ${matched.length ? `<section class="keyword-panel"><div class="card-head"><div><h3>Matched Keywords</h3><p class="chart-subtitle">Keywords and phrases that directly influenced the rule-based score.</p></div><span class="chart-badge">Trigger Map</span></div><div class="keyword-chip-row">${matched.map((keyword) => `<span class="keyword-chip ${keyword.className}">${auth.escapeHtml(keyword.label)}</span>`).join('')}</div></section>` : ''}
      ${actions.length ? `<section class="action-panel"><div class="card-head"><div><h3>Recommended Action</h3><p class="chart-subtitle">Immediate next steps based on the signals detected.</p></div><span class="chart-badge">Action Plan</span></div><div class="action-list">${actions.map((action) => `<article class="action-card ${action.className}"><strong>${auth.escapeHtml(action.title)}</strong><p>${auth.escapeHtml(action.text)}</p></article>`).join('')}</div></section>` : ''}
      <h3>Issues found</h3>
      ${issuesMarkup}
      <h3>Suggestions</h3>
      ${suggestionsMarkup}
    `;
  }

  async function renderReportPage() {
    const node = document.getElementById('reportContent');
    if (!node) return;
    const { searches } = await getUserCollections();
    const latest = searches[0];
    if (!latest) {
      auth.setHTML('reportContent', '<div class="note">No saved scan is available yet. Run a website, payment, email, or password check first.</div>');
      return;
    }
    auth.setHTML('reportContent', buildReportMarkup(latest));
    document.getElementById('printReportBtn')?.addEventListener('click', () => {
      const printWindow = window.open('', '_blank', 'width=980,height=720');
      if (!printWindow) return;
      const reportCssUrl = new URL('css/app-pages.css', window.location.href).href;
      printWindow.document.write(`
        <html>
          <head>
            <title>CyberShield Security Report</title>
            <link rel="preconnect" href="https://fonts.googleapis.com">
            <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
            <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;800&family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">
            <link rel="stylesheet" href="${reportCssUrl}">
          </head>
          <body>
            <main class="main container">
              <section class="hero-card">
                <p class="eyebrow">Security Report</p>
                <h1>CyberShield Printable Report</h1>
                <p class="lead">Latest saved security result with evidence, action guidance, and recommendations.</p>
              </section>
              <section class="result-card" style="margin-top:18px;">${buildReportMarkup(latest)}</section>
            </main>
          </body>
        </html>
      `);
      printWindow.document.close();
      printWindow.focus();
      setTimeout(() => printWindow.print(), 400);
    }, { once: true });
  }

  function evaluatePasswordSecurity(password) {
    let strength = 0;
    const issues = [];
    const suggestions = [];
    const uniqueChars = new Set(password).size;
    const commonTokens = /(1234|password|passw0rd|qwerty|admin|abc|welcome|india|letmein|iloveyou|dragon|monkey|football|pass@123|admin@123|p@ssw0rd|welcome@123)/i;
    const normalizedLetters = password
      .toLowerCase()
      .replace(/[@4]/g, 'a')
      .replace(/[3]/g, 'e')
      .replace(/[1!]/g, 'i')
      .replace(/[0]/g, 'o')
      .replace(/[$5]/g, 's');

    const checks = {
      length: password.length >= 12,
      uppercase: /[A-Z]/.test(password),
      lowercase: /[a-z]/.test(password),
      number: /\d/.test(password),
      symbol: /[^A-Za-z0-9]/.test(password)
    };

    if (password.length >= 18) strength += 38;
    else if (password.length >= 14) strength += 30;
    else if (password.length >= 12) strength += 24;
    else if (password.length >= 8) strength += 12;
    else issues.push('Increase the password length to at least 12 characters.');

    if (checks.uppercase) strength += 10; else issues.push('Use at least one uppercase letter.');
    if (checks.lowercase) strength += 10; else issues.push('Use lowercase letters.');
    if (checks.number) strength += 10; else issues.push('Add at least one number.');
    if (checks.symbol) strength += 12; else issues.push('Add a symbol like @, #, or !.');
    if (uniqueChars >= Math.max(8, Math.floor(password.length * 0.65))) strength += 10; else issues.push('Avoid repeating the same characters or chunks.');

    if (commonTokens.test(password)) {
      strength -= 24;
      issues.push('The password contains a common predictable or breached pattern.');
    }
    if (/(password|welcome|admin|qwerty)/.test(normalizedLetters)) {
      strength -= 20;
      issues.push('The password hides a common word with simple substitutions.');
    }
    if (/(.)\1{2,}/.test(password) || /(\w{2,5})\1{1,}/i.test(password)) {
      strength -= 14;
      issues.push('The password repeats characters or word chunks too much.');
    }
    if (/0123|1234|2345|abcd|bcde|qwer|asdf|zxcv/i.test(password)) {
      strength -= 16;
      issues.push('The password contains an easy keyboard or alphabet sequence.');
    }
    if (/^[A-Za-z]+$/.test(password) || /^\d+$/.test(password)) {
      strength -= 18;
      issues.push('The password uses only one character type.');
    }
    if (/19\d{2}|20\d{2}|\b\d{6,10}\b/.test(password)) {
      strength -= 14;
      issues.push('The password appears to contain a date or long number pattern.');
    }
    if (/gmail|yahoo|outlook|hotmail/i.test(password) || /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(password)) {
      strength -= 18;
      issues.push('Avoid using email-style text inside the password.');
    }

    strength = Math.max(0, Math.min(100, strength));
    const passwordComboSignals = [
      commonTokens.test(password) || /(password|welcome|admin|qwerty)/.test(normalizedLetters) ? 'Common Breached Pattern' : '',
      /(\w{2,5})\1{1,}/i.test(password) || /(.)\1{2,}/.test(password) ? 'Repeated Structure' : '',
      /0123|1234|2345|abcd|bcde|qwer|asdf|zxcv/i.test(password) ? 'Sequence Pattern' : '',
      /^[A-Za-z]+$/.test(password) || /^\d+$/.test(password) ? 'Single Character Type' : '',
      /19\d{2}|20\d{2}|\b\d{6,10}\b/.test(password) ? 'Date Or Number Pattern' : '',
      /gmail|yahoo|outlook|hotmail/i.test(password) || /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(password) ? 'Identifier Reuse' : ''
    ].filter(Boolean);

    if (!checks.length) suggestions.push('Increase length to at least 12 characters.');
    if (!checks.uppercase) suggestions.push('Use uppercase letters.');
    if (!checks.symbol) suggestions.push('Add symbols.');
    if (!checks.number) suggestions.push('Include numbers.');
    if (strength < 65) suggestions.push('Use a longer unique passphrase instead of names, dates, or patterns.');
    if (strength < 55) suggestions.push('Use a password manager to generate and store unique passwords.');

    return {
      strength,
      score: 100 - strength,
      checks,
      issues,
      suggestions,
      comboSignals: passwordComboSignals
    };
  }

  function renderPasswordFeedback(password) {
    const node = document.getElementById('passwordFeedback');
    if (!node) return;
    if (!password) {
      auth.setHTML('passwordFeedback', '<div class="note">Live password guidance will appear here while you type.</div>');
      return;
    }
    const review = evaluatePasswordSecurity(password);
    const verdict = review.strength >= 75 ? { label: 'Strong', className: 'safe' } : review.strength >= 50 ? { label: 'Moderate', className: 'suspicious' } : { label: 'Weak', className: 'dangerous' };
    auth.setHTML('passwordFeedback', `
      <div class="password-feedback-card">
        <div class="card-head">
          <div>
            <h3>Live Password Feedback</h3>
            <p class="chart-subtitle">Rule-based checks update instantly as you type.</p>
          </div>
          <span class="status-pill ${verdict.className}">${verdict.label}</span>
        </div>
        <div class="meter-track"><span class="meter-fill risk" style="width:${review.strength}%"></span></div>
        <div class="password-check-grid">
          <span class="history-pill ${review.checks.length ? 'safe' : 'dangerous'}">12+ characters</span>
          <span class="history-pill ${review.checks.uppercase ? 'safe' : 'dangerous'}">Uppercase</span>
          <span class="history-pill ${review.checks.lowercase ? 'safe' : 'dangerous'}">Lowercase</span>
          <span class="history-pill ${review.checks.number ? 'safe' : 'dangerous'}">Number</span>
          <span class="history-pill ${review.checks.symbol ? 'safe' : 'dangerous'}">Symbol</span>
        </div>
        <p class="muted">${auth.escapeHtml((review.suggestions[0] || 'Your password is looking strong.').replace(/\.$/, ''))}.</p>
      </div>
    `);
  }

  function resultMarkup(result, secondaryLabel, secondaryValue) {
    const authenticity = getAuthenticityLabel(result);
    const showInlineAction = result.type !== 'password-test' && result.type !== 'password-suggestion';
    const topIssues = (result.issues || []).slice(0, 2);
    const issuesMarkup = topIssues.length
      ? `<ul>${topIssues.map((item) => `<li>${auth.escapeHtml(item)}</li>`).join('')}</ul>`
      : '<p class="muted">No major issues found.</p>';
    const summaryRows = [
      { label: 'Score', value: `${result.score}/100` },
      { label: 'Target', value: secondaryValue ? result.target : result.summary || result.target },
      { label: secondaryLabel, value: secondaryValue || result.featureLabel }
    ];

    if (authenticity) {
      summaryRows.push({ label: 'Detection', value: authenticity });
    }

    return `
      <div class="result-stack">
        <section class="result-block">
          <div class="result-pill-row">
            <span class="status-pill ${result.status.className}">${result.status.label}</span>
            ${authenticity ? `<span class="status-pill ${authenticity === 'Likely Safe' ? 'safe' : 'suspicious'}">${auth.escapeHtml(authenticity)}</span>` : ''}
          </div>
          <div class="result-grid">
            ${summaryRows.map((row) => `
              <article>
                <span>${auth.escapeHtml(row.label)}</span>
                <strong>${auth.escapeHtml(row.value || 'N/A')}</strong>
              </article>
            `).join('')}
          </div>
          ${result.warningMessage ? `<div class="note dangerous warning-banner">${auth.escapeHtml(result.warningMessage)}</div>` : ''}
          ${buildComboBadge(result)}
        </section>
        ${(result.confidence || result.strength != null || result.riskBreakdown) ? `
          <section class="result-block">
            ${result.confidence ? `<div class="note">Confidence: ${auth.escapeHtml(result.confidence)}</div>` : ''}
            ${result.strength != null ? `<div class="note">Password strength: ${result.strength}/100</div>` : ''}
            ${result.riskBreakdown ? `<div class="note">Risk drivers: Structure ${result.riskBreakdown.structure || 0}% • Keywords ${result.riskBreakdown.keywords || 0}% • Length ${result.riskBreakdown.length || 0}%</div>` : ''}
            ${buildConfidenceMeter(result)}
          </section>
        ` : ''}
        <section class="result-block">
          <h3>Signal Summary</h3>
          ${buildSignalSummary(result)}
        </section>
        ${showInlineAction ? `<section class="result-block">${buildRecommendedAction(result)}</section>` : ''}
        <section class="result-block">
          <h3>Top Issues</h3>
          ${issuesMarkup}
        </section>
      </div>
    `;
  }

  function redirectAfterAuth() {
    const target = auth.consumePendingFeature();
    window.location.href = target || 'features.html';
  }

  function bindFeatureRedirectTiles(selector) {
    document.querySelectorAll(selector).forEach((tile) => {
      tile.addEventListener('click', () => {
        const target = tile.getAttribute('data-target');
        const state = auth.getState();
        if (state.currentUser) {
          window.location.href = target;
          return;
        }
        auth.setPendingFeature(target);
        window.location.href = 'login.html';
      });
    });
  }

  function bindBackLinks() {
    document.querySelectorAll('.back-link').forEach((button) => {
      button.addEventListener('click', () => {
        const fallback = button.getAttribute('data-fallback') || 'features.html';
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = fallback;
        }
      });
    });
  }

  function renderPageHeaderAuth() {
    const state = auth.getState();
    const isLoggedIn = Boolean(state.currentUser);
    const isAdminPage = Boolean(document.getElementById('adminDashboardPage')) || /admin-login\.html$/i.test(window.location.pathname);
    if (isAdminPage) return;

    document.querySelectorAll('.nav-links').forEach((nav) => {
      let profileLink = Array.from(nav.querySelectorAll('a')).find((link) => {
        const href = link.getAttribute('href') || '';
        return href === 'profile.html' || href === 'login.html' || link.classList.contains('nav-login') || link.dataset.authPrimary === 'true';
      });

      if (!profileLink) {
        profileLink = document.createElement('a');
        nav.appendChild(profileLink);
      }

      profileLink.dataset.authPrimary = 'true';
      profileLink.classList.add('nav-auth-primary');
      profileLink.textContent = isLoggedIn ? 'Profile' : 'Login';
      profileLink.setAttribute('href', isLoggedIn ? 'profile.html' : 'login.html');

      const existingLogout = nav.querySelector('[data-auth-logout="true"]');
      if (existingLogout) existingLogout.remove();

      if (isLoggedIn) {
        const logoutLink = document.createElement('a');
        logoutLink.href = 'index.html';
        logoutLink.id = 'logoutEverywhereBtn';
        logoutLink.dataset.authLogout = 'true';
        logoutLink.className = 'nav-logout-link';
        logoutLink.textContent = 'Logout';
        nav.appendChild(logoutLink);
      }

      auth.mountThemeToggle?.();
    });
  }

  function bindAuthPages() {
    const resetEmailInput = document.getElementById('resetEmail');
    const resetRequestPanel = document.getElementById('resetRequestPanel');
    if (document.getElementById('completeResetBtn')) {
      const codeInput = document.getElementById('resetVerificationCode');
      const newPasswordInput = document.getElementById('newResetPassword');
      const confirmPasswordInput = document.getElementById('confirmResetPassword');
      if (codeInput) codeInput.disabled = true;
      if (newPasswordInput) newPasswordInput.disabled = true;
      if (confirmPasswordInput) confirmPasswordInput.disabled = true;
      auth.setText('resetPageMessage', 'Confirm your registered email first. We will email you a verification code, then you can enter your new password below.');
    }

    document.getElementById('pageLoginBtn')?.addEventListener('click', async () => {
      const email = document.getElementById('loginEmail').value;
      const password = document.getElementById('loginPassword').value;
      const remote = api ? await api.login(email, password) : null;
      const response = remote || auth.login(email, password);
      if (remote && remote.ok && remote.user) {
        auth.setAuthSession(remote.user, remote.token || null);
      }
      auth.setText('authPageMessage', response.ok ? `${response.message} Redirecting...` : response.message);
      if (response.ok) {
        window.setTimeout(redirectAfterAuth, 650);
      }
    });

    document.getElementById('pageSignupBtn')?.addEventListener('click', async () => {
      const name = document.getElementById('fullName').value;
      const email = document.getElementById('signupEmail').value;
      const password = document.getElementById('signupPassword').value;
      const remote = api ? await api.signup(name, email, password) : null;
      const response = remote || auth.signup(name, email, password);
      if (remote && remote.ok && remote.user) {
        auth.setAuthSession(remote.user, remote.token || null);
      }
      auth.setText('signupPageMessage', response.ok ? `${response.message} Redirecting...` : response.message);
      if (response.ok) {
        window.setTimeout(redirectAfterAuth, 650);
      }
    });

    document.getElementById('resetPasswordBtn')?.addEventListener('click', async () => {
      const email = document.getElementById('resetEmail').value;
      const remote = api ? await api.requestReset(email) : null;
      const response = remote || auth.requestPasswordReset(email);
      const resetMessage = response.detail ? `${response.message} (${response.detail})` : response.message;
      if (response?.ok) {
        document.getElementById('resetVerificationCode')?.removeAttribute('disabled');
        document.getElementById('newResetPassword')?.removeAttribute('disabled');
        document.getElementById('confirmResetPassword')?.removeAttribute('disabled');
        auth.setHTML('resetPageMessage', `
          <strong>Verification email sent</strong>
          <p>${auth.escapeHtml(resetMessage)}</p>
          <p class="reset-timer-line">Code active for <span id="resetCountdown">15:00</span></p>
        `);
        startResetCountdown(response.expiresAt);
        return;
      }
      auth.setText('resetPageMessage', resetMessage || 'Unable to process the reset request right now.');
    });

    document.getElementById('completeResetBtn')?.addEventListener('click', async () => {
      const email = document.getElementById('resetEmail').value;
      const resetCode = document.getElementById('resetVerificationCode').value;
      if (!email || !resetCode) {
        auth.setText('resetPageMessage', 'Enter your email and the verification code from your inbox before setting the new password.');
        return;
      }
      const newPassword = document.getElementById('newResetPassword').value;
      const confirmPassword = document.getElementById('confirmResetPassword').value;
      const remote = api ? await api.completeReset(email, resetCode, newPassword, confirmPassword) : null;
      const response = remote || auth.completePasswordReset(email, resetCode, newPassword, confirmPassword);
      auth.setText('resetPageMessage', response.message);
      if (response.ok) {
        window.setTimeout(() => { window.location.href = 'login.html'; }, 900);
      }
    });

    document.getElementById('adminPageLoginBtn')?.addEventListener('click', async () => {
      const email = document.getElementById('adminEmail').value;
      const password = document.getElementById('adminPassword').value;
      const response = api ? await api.adminLogin(email, password) : null;
      if (!response) {
        auth.setAdminSession(null);
        auth.setText('adminPageMessage', 'Admin backend is not reachable. Start it with: node server/server.js');
        return;
      }
      if (response.ok && response.token) {
        auth.setAdminSession(response.token);
      } else {
        auth.setAdminSession(null);
      }
      auth.setText('adminPageMessage', response.ok ? 'Admin access granted. Redirecting...' : response.message);
      if (response.ok) {
        window.setTimeout(() => { window.location.href = 'admin-dashboard.html'; }, 650);
      }
    });
  }

  function bindLogout() {
    document.getElementById('logoutEverywhereBtn')?.addEventListener('click', (event) => {
      event.preventDefault();
      auth.logout();
      window.location.href = 'index.html';
    });
    document.getElementById('adminLogoutBtn')?.addEventListener('click', async (event) => {
      event.preventDefault();
      if (auth.getState().adminToken && api) {
        await api.adminLogout();
      }
      auth.setAdminSession(null);
      window.location.href = 'admin-login.html';
    });
  }

  function renderFeaturesPage() {
    const list = document.getElementById('featuresSummary');
    if (!list) return;
    list.innerHTML = `
      <article class="item"><div><strong>Website Scan</strong><p>Checks URL structure, risky keywords, fake login clues, redirects, and suspicious domain patterns.</p></div></article>
      <article class="item"><div><strong>Payment Identification</strong><p>Checks UPI IDs, payment messages, pressure language, fake links, collect requests, and credential theft patterns.</p></div></article>
      <article class="item"><div><strong>Fake OTP Detection</strong><p>Checks urgent OTP scams, forced verification wording, click-now prompts, shortened links, and OTP-sharing traps.</p></div></article>
      <article class="item"><div><strong>Password Security Test</strong><p>Measures password length, complexity, repetition, and weak sequence exposure.</p></div></article>
      <article class="item"><div><strong>Strong Password Suggestion</strong><p>Generates stronger passwords with balanced character types.</p></div></article>
      <article class="item"><div><strong>Email Fraud Detection</strong><p>Flags suspicious sender behavior, phishing wording, links, attachment bait, and credential requests.</p></div></article>
    `;
  }

  async function getUserCollections() {
    const current = auth.getState().currentUser;
    const localData = {
      user: current ? {
        name: current.name,
        email: current.email,
        createdAt: null,
        resetMethod: 'Email verification code'
      } : null,
      searches: auth.getVisibleSearches(),
      complaints: auth.getVisibleComplaints(),
      feedback: auth.getVisibleFeedback()
    };
    if (!current || !api) return localData;
    const remote = await api.getUserData();
    if (remote && remote.ok && remote.data) {
      return {
        user: remote.data.user || localData.user,
        searches: Array.isArray(remote.data.searches) ? remote.data.searches : [],
        complaints: Array.isArray(remote.data.complaints) ? remote.data.complaints : [],
        feedback: Array.isArray(remote.data.feedback) ? remote.data.feedback : []
      };
    }
    return localData;
  }

  async function renderProfilePage() {
    if (!document.getElementById('profilePage')) return;
    const state = auth.getState();
    const { user, searches, complaints, feedback } = await getUserCollections();
    auth.setText('profileName', state.currentUser ? state.currentUser.name : 'Guest User');
    auth.setText('profileEmail', state.currentUser ? state.currentUser.email : 'guest@local');
    auth.setText('profileSearchCount', searches.length);
    auth.setText('profileComplaintCount', complaints.length);
    auth.setText('profileFeedbackCount', feedback.length);
    auth.setText('profileCreatedAt', user && user.createdAt ? auth.formatDate(user.createdAt, true) : 'Not available');
    auth.setHTML('profileHistory', searches.length ? charts.renderSearchList(searches, 8, 'item') : '<div class="note">No feature history available yet.</div>');
    auth.setHTML('profileComplaints', complaints.length ? complaints.map((item) => `<article class="item"><div><strong>${auth.escapeHtml(item.target)}</strong><p>${auth.escapeHtml(item.description)}</p><small>${auth.formatDate(item.createdAt, true)}</small></div></article>`).join('') : '<div class="note">No complaints filed yet.</div>');
    auth.setHTML('profileFeedback', feedback.length ? feedback.map((item) => `<article class="item"><div><strong>${auth.escapeHtml(item.name)}</strong><p>${auth.escapeHtml(item.text)}</p><small>${auth.formatDate(item.createdAt, true)}</small></div></article>`).join('') : '<div class="note">No feedback submitted yet.</div>');
  }

  async function renderHistoryPage() {
    const node = document.getElementById('historyList');
    if (!node) return;
    const { searches } = await getUserCollections();
    const historyEntries = storage && typeof storage.getVisibleHistory === 'function'
      ? storage.getVisibleHistory(auth.currentEmail(), searches)
      : searches;
    auth.setHTML('historyList', historyEntries.length ? historyEntries.slice(0, 40).map((entry) => `
      <article class="item history-item">
        <div>
          <strong>${auth.escapeHtml(entry.featureLabel || entry.type || 'Security Check')}</strong>
          <p><span class="history-label">Input:</span> ${auth.escapeHtml(entry.input || entry.target || entry.summary || 'No input provided')}</p>
          <p><span class="history-label">Result:</span> ${auth.escapeHtml(entry.status ? entry.status.label : 'Saved')} ${entry.authenticity ? `• ${auth.escapeHtml(entry.authenticity)}` : ''}</p>
          <small>${auth.formatDate(entry.createdAt, true)} by ${auth.escapeHtml(entry.userEmail || auth.currentEmail())}</small>
        </div>
        <div class="history-meta">
          <span class="status-pill ${entry.status ? entry.status.className : 'safe'}">${entry.status ? entry.status.label : 'Saved'}</span>
          <span class="history-pill ${entry.score >= 70 ? 'dangerous' : entry.score >= 35 ? 'suspicious' : 'safe'}">${entry.score != null ? `${entry.score}% risk` : 'Saved'}</span>
        </div>
      </article>
    `).join('') : '<div class="note">No scan history available yet.</div>');
  }

  async function renderComplaintPage() {
    const node = document.getElementById('complaintHistory');
    if (!node) return;
    const { complaints } = await getUserCollections();
    auth.setHTML('complaintHistory', complaints.length ? complaints.map((item) => `<article class="item"><div><strong>${auth.escapeHtml(item.target)}</strong><p>${auth.escapeHtml(item.description)}</p><small>${auth.formatDate(item.createdAt, true)}</small></div></article>`).join('') : '<div class="note">No complaints filed yet.</div>');
  }

  async function renderFeedbackPage() {
    const node = document.getElementById('feedbackHistory');
    if (!node) return;
    const { feedback } = await getUserCollections();
    auth.setHTML('feedbackHistory', feedback.length ? feedback.map((item) => `<article class="item"><div><strong>${auth.escapeHtml(item.name)}</strong><p>${auth.escapeHtml(item.text)}</p><small>${auth.formatDate(item.createdAt, true)}</small></div></article>`).join('') : '<div class="note">No feedback submitted yet.</div>');
  }

  function renderSupportTabs() {
    const tabButtons = document.querySelectorAll('[data-support-tab]');
    const panels = document.querySelectorAll('[data-support-panel]');
    if (!tabButtons.length) return;
    tabButtons.forEach((button) => {
      button.addEventListener('click', () => {
        const target = button.getAttribute('data-support-tab');
        tabButtons.forEach((item) => item.classList.remove('active'));
        panels.forEach((panel) => panel.classList.add('hidden'));
        button.classList.add('active');
        document.querySelector(`[data-support-panel="${target}"]`)?.classList.remove('hidden');
      });
    });
  }

  async function renderFeatureDashboard() {
    const legacyDashboard = document.getElementById('featureDashboard');
    const mainDashboard = document.getElementById('dashboardPage');
    if (!legacyDashboard && !mainDashboard) return;
    const { searches } = await getUserCollections();
    const stats = charts.getStats(searches);
    const state = auth.getState();
    const userName = state.currentUser ? state.currentUser.name : 'Guest';
    const ratio = `${stats.safe} / ${stats.dangerous}`;
    const userInsightMap = {
      dashboardPie: {
        headline: 'Threat Types',
        body: 'This shows how your stored results are split between safe, suspicious, and dangerous checks.',
        bullets: [
          'More dangerous results usually means you are checking riskier targets.',
          'A strong safe share suggests most of your recent checks were low risk.'
        ]
      },
      dashboardHistory: {
        headline: 'Scan History',
        body: 'This tracks how many scans you ran across recent days.',
        bullets: [
          'Spikes usually mean a period of higher investigation or concern.',
          'Use it to compare quiet days against heavy analysis days.'
        ]
      },
      featurePie: {
        headline: 'Threat Types',
        body: 'This chart gives a quick split of your visible saved security outcomes.',
        bullets: [
          'Watch for growing suspicious or dangerous slices over time.',
          'Safe checks still deserve manual verification when needed.'
        ]
      },
      featureHistoryChart: {
        headline: 'Feature Activity Trend',
        body: 'This timeline shows how your feature usage builds over recent days.',
        bullets: [
          'Repeated scan days can reveal ongoing concern about one topic.',
          'Use the trend to spot surges in your personal activity.'
        ]
      }
    };

    function bindUserChartInsights() {
      const hasPanel = document.getElementById('dashboardChartInsightTitle') || document.getElementById('featureChartInsightTitle');
      if (!hasPanel) return;
      if (window.__userChartFocusHandler) {
        window.removeEventListener('cybershield:chart-focus', window.__userChartFocusHandler);
      }
      window.__userChartFocusHandler = (event) => {
        const detail = event.detail || {};
        const insight = userInsightMap[detail.canvasId] || {
          headline: detail.title || 'Chart Insight',
          body: 'This selected chart point gives you a focused reading of your recent activity.',
          bullets: [
            'Compare this selected metric with earlier activity for context.',
            'Use repeated clicks to understand your trend, not just one value.'
          ]
        };
        const titleId = document.getElementById('dashboardChartInsightTitle') ? 'dashboardChartInsightTitle' : 'featureChartInsightTitle';
        const textId = document.getElementById('dashboardChartInsightText') ? 'dashboardChartInsightText' : 'featureChartInsightText';
        const metricId = document.getElementById('dashboardChartInsightMetric') ? 'dashboardChartInsightMetric' : 'featureChartInsightMetric';
        const reasonId = document.getElementById('dashboardChartInsightReason') ? 'dashboardChartInsightReason' : 'featureChartInsightReason';
        const pointsId = document.getElementById('dashboardChartInsightPoints') ? 'dashboardChartInsightPoints' : 'featureChartInsightPoints';
        auth.setText(titleId, insight.headline);
        auth.setText(metricId, detail.label || 'Nothing pinned yet');
        auth.setText(textId, detail.label ? `${detail.label}. ${insight.body}` : 'Select one of your dashboard chart elements to inspect the selected metric in plain language.');
        auth.setText(reasonId, detail.subtitle || insight.body);
        auth.setHTML(pointsId, (insight.bullets || []).map((item, index) => `
          <span class="status-pill ${index === 0 ? 'safe' : index === 1 ? 'suspicious' : 'dangerous'}">${auth.escapeHtml(item)}</span>
        `).join(''));
      };
      window.addEventListener('cybershield:chart-focus', window.__userChartFocusHandler);
    }

    if (legacyDashboard) {
      auth.setText('featureTotal', searches.length);
      auth.setText('featureDanger', stats.dangerous);
      auth.setText('featureUser', userName);
      auth.setHTML('featureRecent', searches.length ? charts.renderSearchList(searches, 8, 'item') : '<div class="note">No feature usage recorded yet.</div>');
      charts.drawThreatPie(document.getElementById('featurePie'), stats);
      charts.drawHistory(document.getElementById('featureHistoryChart'), searches);
      bindUserChartInsights();
    }

    if (mainDashboard) {
      auth.setText('dashTotal', searches.length);
      auth.setText('dashRatio', ratio);
      auth.setText('dashDanger', stats.dangerous);
      auth.setText('dashUser', userName);
      auth.setHTML('dashboardRecent', searches.length ? charts.renderSearchList(searches, 8, 'item') : '<div class="note">No feature usage recorded yet.</div>');
      charts.drawThreatPie(document.getElementById('dashboardPie'), stats);
      charts.drawHistory(document.getElementById('dashboardHistory'), searches);
      bindUserChartInsights();
    }
  }

  async function handleWebsiteScan() {
    const button = document.getElementById('runScanBtn');
    setButtonLoading(button, true, 'Scanning');
    auth.setHTML('featureResult', '<div class="note">Running website scan<span class="loading-dots"></span></div>');
    try {
      await delay(350);
      const url = document.getElementById('scanUrlInput').value;
      const collections = await getUserCollections();
      const remote = api ? await api.scanWebsite(url, auth.currentEmail()) : null;
      const result = remote && remote.ok ? remote.result : scanner.analyzeUrlValue(url);
      if (result.error) {
        auth.setHTML('featureResult', `<div class="note dangerous">${auth.escapeHtml(result.error)}</div>`);
        return;
      }
      if (!(remote && remote.ok)) auth.addSearch(result, 80);
      auth.setHTML('featureResult', resultMarkup(result, 'Hostname', result.hostname));
      document.getElementById('scanComparisonPanel')?.classList.remove('hidden');
      charts.drawRiskComparison(document.getElementById('scanComparisonChart'), result, collections.searches || []);
      auth.setHTML('scanComparisonNotes', `
        <article class="item"><div><strong>Current Verdict</strong><p>${auth.escapeHtml(result.status.label)} at ${result.score}/100</p></div></article>
        <article class="item"><div><strong>Fake vs Real</strong><p>${auth.escapeHtml(getAuthenticityLabel(result) || 'Rule-based assessment')}</p></div></article>
        <article class="item"><div><strong>Confidence</strong><p>${auth.escapeHtml(result.confidence || 'Rule-based structural analysis')}</p></div></article>
        <article class="item"><div><strong>Risk Zones</strong><p>Background bands show Safe, Suspicious, and Dangerous thresholds using the same website neon color system.</p></div></article>
      `);
    } finally {
      setButtonLoading(button, false);
    }
  }

  async function handlePaymentCheck() {
    const button = document.getElementById('runPaymentBtn');
    setButtonLoading(button, true, 'Checking');
    auth.setHTML('featureResult', '<div class="note">Inspecting payment message<span class="loading-dots"></span></div>');
    try {
      await delay(350);
      const upiId = document.getElementById('fraudUpiInput').value;
      const message = document.getElementById('fraudMessageInput').value;
      const collections = await getUserCollections();
      const remote = api ? await api.scanPayment(upiId, message, auth.currentEmail()) : null;
      const result = remote && remote.ok ? remote.result : fraud.analyzePaymentValue(upiId, message);
      if (result.error) {
        auth.setHTML('featureResult', `<div class="note dangerous">${auth.escapeHtml(result.error)}</div>`);
        return;
      }
      if (!(remote && remote.ok)) auth.addSearch(result, 80);
      auth.setHTML('featureResult', resultMarkup(result, 'Classification', result.scamCategory || result.status.label));
      document.getElementById('paymentComparisonPanel')?.classList.remove('hidden');
      charts.drawFeatureRiskComparison(document.getElementById('paymentComparisonChart'), {
        result,
        recentEntries: collections.searches || [],
        featureKey: 'payment',
        title: 'Payment Fraud Comparison',
        subtitle: 'Cyan and green bars compare current payment risk with your recent payment average.',
        primaryColor: '#18e0ff',
        secondaryColor: '#3ef2b2',
        trendColor: '#8f5bff',
        emptyText: 'No previous payment scans yet for trend comparison.'
      });
      auth.setHTML('paymentComparisonNotes', `
        <article class="item"><div><strong>Current Verdict</strong><p>${auth.escapeHtml(result.status.label)} at ${result.score}/100</p></div></article>
        <article class="item"><div><strong>Classification</strong><p>${auth.escapeHtml(result.scamCategory || getAuthenticityLabel(result) || 'Payment fraud review')}</p></div></article>
        <article class="item"><div><strong>Pattern Focus</strong><p>Comparison emphasizes payment fraud, credential theft, collect-request abuse, and suspicious sender patterns.</p></div></article>
      `);
    } finally {
      setButtonLoading(button, false);
    }
  }

  async function handleOtpDetection() {
    const button = document.getElementById('runOtpDetectionBtn');
    setButtonLoading(button, true, 'Scanning');
    auth.setHTML('featureResult', '<div class="note">Inspecting OTP message<span class="loading-dots"></span></div>');
    try {
      await delay(300);
      const message = document.getElementById('otpMessageInput').value;
      const collections = await getUserCollections();
      const remote = api ? await api.scanOtp(message, auth.currentEmail()) : null;
      const result = remote && remote.ok ? remote.result : fraud.analyzeOtpValue(message);
      if (result.error) {
        auth.setHTML('featureResult', `<div class="note dangerous">${auth.escapeHtml(result.error)}</div>`);
        return;
      }
      if (!(remote && remote.ok)) auth.addSearch(result, 80);
      auth.setHTML('featureResult', resultMarkup(result, 'Classification', result.scamCategory));
      document.getElementById('otpComparisonPanel')?.classList.remove('hidden');
      charts.drawFeatureRiskComparison(document.getElementById('otpComparisonChart'), {
        result,
        recentEntries: collections.searches || [],
        featureKey: 'otpDetection',
        title: 'OTP Scam Comparison',
        subtitle: 'Cyan and green bars compare current OTP risk with your recent OTP checks.',
        primaryColor: '#ff5a7a',
        secondaryColor: '#18e0ff',
        trendColor: '#8f5bff',
        emptyText: 'No previous OTP detections yet for trend comparison.'
      });
      auth.setHTML('otpComparisonNotes', `
        <article class="item"><div><strong>Current Verdict</strong><p>${auth.escapeHtml(result.status.label)} at ${result.score}/100</p></div></article>
        <article class="item"><div><strong>Classification</strong><p>${auth.escapeHtml(result.scamCategory || getAuthenticityLabel(result) || 'OTP review')}</p></div></article>
        <article class="item"><div><strong>Pattern Focus</strong><p>Comparison emphasizes OTP urgency, verify wording, click-now prompts, shortened links, and OTP-sharing requests.</p></div></article>
      `);
    } finally {
      setButtonLoading(button, false);
    }
  }

  async function handlePasswordTest() {
    const button = document.getElementById('runPasswordTestBtn');
    const actionNodeId = 'passwordTestAction';
    setButtonLoading(button, true, 'Testing');
    const password = document.getElementById('passwordTestInput').value.trim();
    if (!password) {
      setButtonLoading(button, false);
      auth.setHTML('featureResult', '<div class="note dangerous">Enter a password to test its security.</div>');
      auth.setHTML(actionNodeId, '');
      return;
    }
    auth.setHTML('featureResult', '<div class="note">Running password analysis<span class="loading-dots"></span></div>');
    auth.setHTML(actionNodeId, '');
    try {
      await delay(250);
      const remote = api ? await api.scanPassword(password, auth.currentEmail()) : null;
      if (remote && remote.ok) {
        auth.addSearch(remote.result, 80);
        auth.setHTML('featureResult', resultMarkup(remote.result, 'Assessment', remote.result.status.label));
        auth.setHTML(actionNodeId, buildRecommendedAction(remote.result));
        return;
      }

      const review = evaluatePasswordSecurity(password);
      const result = {
        feature: 'passwordTest',
        featureLabel: 'Password Security Test',
        type: 'password-test',
        input: 'User password strength test',
        target: 'User password strength test',
        summary: `Risk check for ${password.length}-character password`,
        score: review.score,
        strength: review.strength,
        status: getStatus(review.score),
        comboSignals: review.comboSignals,
        issues: review.issues,
        suggestions: review.suggestions.length ? review.suggestions : ['Your password looks strong, but never reuse it across websites.'],
        createdAt: new Date().toISOString()
      };
      auth.addSearch(result, 80);
      auth.setHTML('featureResult', resultMarkup(result, 'Assessment', result.status.label));
      auth.setHTML(actionNodeId, buildRecommendedAction(result));
    } finally {
      setButtonLoading(button, false);
    }
  }

  function handlePasswordSuggestion() {
    const button = document.getElementById('runPasswordSuggestionBtn');
    const actionNodeId = 'passwordSuggestionAction';
    setButtonLoading(button, true, 'Generating');
    auth.setHTML(actionNodeId, '');
    const length = Number(document.getElementById('passwordLengthInput').value || 16);
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const symbols = '!@#$%^&*';
    const all = `${upper}${lower}${digits}${symbols}`;
    const size = Math.max(12, Math.min(32, length));
    const seed = [
      upper[Math.floor(Math.random() * upper.length)],
      lower[Math.floor(Math.random() * lower.length)],
      digits[Math.floor(Math.random() * digits.length)],
      symbols[Math.floor(Math.random() * symbols.length)]
    ];

    while (seed.length < size) {
      seed.push(all[Math.floor(Math.random() * all.length)]);
    }

    const generated = seed
      .map((char, index, array) => ({ char, sort: Math.random() + index / array.length }))
      .sort((a, b) => a.sort - b.sort)
      .map((item) => item.char)
      .join('');

    const result = {
      feature: 'passwordSuggestion',
      featureLabel: 'Strong Password Suggestion',
      type: 'password-suggestion',
      input: `Requested length ${size}`,
      target: generated,
      summary: `Generated ${size}-character strong password`,
      score: 95,
      status: getStatus(5),
      confidence: 'High confidence in generated password strength',
      issues: ['Store this password in a password manager instead of reusing it manually.'],
      suggestions: ['Use a unique generated password for every important account.'],
      createdAt: new Date().toISOString()
    };
    auth.addSearch(result, 80);
    auth.setHTML('featureResult', resultMarkup(result, 'Length', String(size)));
    auth.setHTML(actionNodeId, buildRecommendedAction(result));
    setButtonLoading(button, false);
  }

  async function handleEmailFraud() {
    const sender = document.getElementById('emailSenderInput').value.trim();
    const subject = document.getElementById('emailSubjectInput').value.trim();
    const body = document.getElementById('emailBodyInput').value.trim();
    if (!sender && !subject && !body) {
      auth.setHTML('featureResult', '<div class="note dangerous">Enter email details to detect possible fraud.</div>');
      return;
    }
    const collections = await getUserCollections();
    const remote = api ? await api.scanEmail(sender, subject, body, auth.currentEmail()) : null;
    if (remote && remote.ok) {
      auth.addSearch(remote.result, 80);
      auth.setHTML('featureResult', resultMarkup(remote.result, 'Sender', sender || remote.result.status.label));
      document.getElementById('emailComparisonPanel')?.classList.remove('hidden');
      charts.drawFeatureRiskComparison(document.getElementById('emailComparisonChart'), {
        result: remote.result,
        recentEntries: collections.searches || [],
        featureKey: 'emailFraud',
        title: 'Email Threat Comparison',
        subtitle: 'Current email risk is compared with your recent email checks and the same cyber risk zones.',
        primaryColor: '#18e0ff',
        secondaryColor: '#3ef2b2',
        trendColor: '#8f5bff',
        emptyText: 'No previous email scans yet for trend comparison.'
      });
      auth.setHTML('emailComparisonNotes', `
        <article class="item"><div><strong>Current Verdict</strong><p>${auth.escapeHtml(remote.result.status.label)} at ${remote.result.score}/100</p></div></article>
        <article class="item"><div><strong>Pattern Focus</strong><p>Comparison weighs spoofed senders, phishing wording, suspicious links, and attachment bait.</p></div></article>
        <article class="item"><div><strong>Trend Reading</strong><p>The violet line shows up to five earlier email checks so you can compare this threat score against recent email activity.</p></div></article>
      `);
      return;
    }

    let score = 0;
    const issues = [];
    const suggestions = [];
    const combined = `${sender} ${subject} ${body}`.toLowerCase();
    const senderLower = sender.toLowerCase();
    const bodyLinks = body.match(/https?:\/\/[^\s]+/gi) || [];
    const businessPhishPattern = /(invoice|billing|statement|payment|pay now|late fees|overdue|outstanding amount|secure payment link|attached pdf|attached file|review attached|prompt attention|immediate attention required)/i;
    const spoofedBillingBrandPattern = /(quickbooks|quick-books|paypal|stripe|xero|zoho|intuit|microsoft|adobe|docusign)/i;

    if (/urgent|verify|suspended|reward|winner|payment failed|reset now|act now|limited time|security alert/.test(combined)) {
      score += 24;
      issues.push('Email uses urgent or manipulative wording.');
    }
    if (/bit\.ly|tinyurl|click here|login now|secure account|confirm account|view document/i.test(combined)) {
      score += 24;
      issues.push('Email contains suspicious login or shortened-link phrasing.');
    }
    if (/claim now|verify now|update now|resolve now|review now|unlock now|respond now/i.test(combined)) {
      score += 20;
      issues.push('Email uses immediate-action bait that is strongly associated with phishing campaigns.');
    }
    if (/withdraw|withdrawal|release amount|claim amount|collect reward/i.test(combined)) {
      score += 18;
      issues.push('Email uses withdrawal or release-money language commonly seen in lottery and reward scams.');
    }
    if (/you won|lottery|jackpot|prize|gift card|cash prize|reward approved|winner/i.test(combined)) {
      score += 24;
      issues.push('Email uses prize or winning-language bait commonly used in scam campaigns.');
    }
    if (/(lottery|won|winner|reward|prize|gift)/i.test(combined) && /(account details|bank details|payment details|claim amount|withdraw|click|link)/i.test(combined)) {
      score += 28;
      issues.push('Email combines reward bait with payout-detail or click instructions, which is a high-risk fraud pattern.');
    }
    if (/account blocked|account locked|mailbox disabled|payment declined|suspended account|verify identity/i.test(combined)) {
      score += 20;
      issues.push('Email pressures you with account or access disruption language to force quick action.');
    }
    if (/invoice overdue|payment pending|failed delivery|document shared|attachment ready|download invoice|review document/i.test(combined)) {
      score += 18;
      issues.push('Email uses document, invoice, or delivery bait that often appears in phishing campaigns.');
    }
    if (/immediate attention required|prompt attention|late fees|overdue|outstanding amount/i.test(combined)) {
      score += 18;
      issues.push('Email uses billing pressure language to rush payment or review actions.');
    }
    if (/attached pdf|attached file|pdf invoice|review the attached pdf|attached statement/i.test(combined)) {
      score += 22;
      issues.push('Email references an attached PDF or statement, which is a common lure in invoice-phishing campaigns.');
    }
    if (/secure payment link|settle the outstanding amount|payment link below|pay the invoice|avoid late fees/i.test(combined)) {
      score += 24;
      issues.push('Email pushes a payment-link workflow, which is a high-risk pattern for invoice and billing phishing scams.');
    }
    if (sender && !/@/.test(sender)) {
      score += 18;
      issues.push('Sender address format looks invalid.');
    }
    const senderDomain = sender.includes('@') ? sender.split('@').pop().toLowerCase() : '';
    if (sender && /@(gmail|yahoo|outlook|hotmail)\./i.test(sender) && /bank|support|security|admin|billing|accounts/i.test(senderLower)) {
      score += 22;
      issues.push('The sender uses a free email domain while pretending to be an official service.');
    }
    if (sender && /(support-paypal-secure|bank-alert|verify-access|billing-secure|update-access|security-team-alert)/i.test(sender)) {
      score += 22;
      issues.push('Sender name looks spoofed or misleading.');
    }
    if (spoofedBillingBrandPattern.test(sender) && senderDomain && senderDomain.includes('-')) {
      score += 22;
      issues.push('The sender combines a known billing or business brand with a modified domain pattern, which is common in invoice phishing.');
    }
    if (senderDomain && (/xn--/.test(senderDomain) || (senderDomain.match(/-/g) || []).length >= 2)) {
      score += 14;
      issues.push('The sender domain uses deceptive formatting patterns often seen in spoofed email infrastructure.');
    }
    if (senderDomain && /\.(top|xyz|click|zip|shop|work|fit)$/.test(senderDomain)) {
      score += 12;
      issues.push('The sender domain uses a less trusted top-level domain often abused in phishing campaigns.');
    }
    if (/password|otp|bank|upi pin|cvv|card number|share credentials|verify identity/i.test(combined)) {
      score += 22;
      issues.push('Email asks for sensitive credentials or financial data.');
    }
    if (/bank details|account details|payment details|withdraw amount|complete withdrawal/i.test(combined)) {
      score += 24;
      issues.push('Email asks for bank or payout details, which is a strong fraud indicator in reward and refund scams.');
    }
    if (/https?:\/[^/\s]|www\.[^\s]+|below link|given below link/i.test(combined)) {
      score += 20;
      issues.push('Email includes a malformed or direct-instruction link pattern often used in phishing messages.');
    }
    if (/invoice attached|download attachment|enable macros|open attached file|zip attached|html attachment/i.test(combined)) {
      score += 24;
      issues.push('The email pushes an attachment workflow commonly used by malware campaigns.');
    }
    if (/dear customer|dear user|valued customer|hello user/i.test(combined)) {
      score += 10;
      issues.push('The email uses generic greetings instead of identifying you properly.');
    }
    if (bodyLinks.length >= 2) {
      score += 12;
      issues.push('The email contains multiple links, increasing phishing risk.');
    }
    if (bodyLinks.length === 1 && /click|tap|open|visit|given below link|below link/i.test(combined)) {
      score += 16;
      issues.push('The email uses a direct click-through instruction with a link, which is a common phishing pattern.');
    }
    if (!sender && /lottery|won|claim|reward|verify|account details|bank details/i.test(combined)) {
      score += 14;
      issues.push('The email content is risky and the sender identity is missing, which increases phishing suspicion.');
    }
    if (sender && !/@/.test(sender) && /lottery|won|claim|reward|account details|bank details/i.test(combined)) {
      score += 18;
      issues.push('The sender format is invalid while the content uses scam-style reward or payout wording.');
    }
    if (/crypto|gift card|wire transfer|remote access|screen share|bank transfer/i.test(combined)) {
      score += 20;
      issues.push('The email requests unusual payment or remote-access actions.');
    }
    if (/dear employee|payroll|invoice overdue|tax refund|purchase order|salary update/i.test(combined) && /click|open|download|review/i.test(combined)) {
      score += 16;
      issues.push('The email mixes workplace or financial process language with action prompts common in phishing campaigns.');
    }
    if (/login from new device|unusual sign-in|account locked|mailbox full/i.test(combined) && bodyLinks.length) {
      score += 18;
      issues.push('The email uses account-alert wording plus links, which is a classic credential-phishing pattern.');
    }
    if (/(invoice|refund|tax refund|salary update|payroll|prize|bonus)/i.test(combined) && /(verify|login|claim|download|review|open)/i.test(combined)) {
      score += 18;
      issues.push('The email combines money or business-process bait with an action request, which is a high-risk phishing pattern.');
    }
    if (businessPhishPattern.test(combined) && /click|open|review|settle|pay|link/i.test(combined)) {
      score += 22;
      issues.push('The email combines invoice or billing language with an action prompt, which is a strong invoice-phishing pattern.');
    }
    if (/whatsapp|telegram|call now|helpline|customer care number|support number/i.test(combined)) {
      score += 14;
      issues.push('The email pushes you toward unofficial support channels, which is common in scam escalation flows.');
    }
    if (!sender) {
      score += 10;
      issues.push('Sender identity is missing, so the email cannot be verified properly.');
    }
    if (senderDomain && /(gmail\.com|yahoo\.com|outlook\.com|hotmail\.com)$/.test(senderDomain) && /invoice|payment|security|billing|helpdesk|support/i.test(combined)) {
      score += 14;
      issues.push('The sender domain is consumer email infrastructure for a message claiming business or security authority.');
    }
    if (senderDomain && /(gmail\.com|yahoo\.com|outlook\.com|hotmail\.com)$/.test(senderDomain) && /lottery|winner|claim|reward|withdraw/i.test(combined)) {
      score += 18;
      issues.push('The sender uses a consumer email service for prize or withdrawal language, which is highly suspicious.');
    }
    if (/unsubscribe|privacy policy/.test(combined) === false && /verify|login|invoice|reset|security alert/i.test(combined)) {
      score += 8;
      issues.push('The message uses high-pressure action language without typical sender trust markers.');
    }
    if ((body.match(/[!?]/g) || []).length >= 3) {
      score += 6;
      issues.push('The email uses excessive alert punctuation, which often appears in phishing messages.');
    }
    const emailCombo = applyComboEscalation(score, issues, suggestions, [
      /you won|lottery|jackpot|prize|gift card|cash prize|reward approved|winner|claim amount|withdraw|collect reward/i.test(combined) ? 'Prize Or Withdrawal Bait' : '',
      /bank details|account details|payment details|withdraw amount|complete withdrawal/i.test(combined) ? 'Payout Details Request' : '',
      /password|otp|bank|upi pin|cvv|card number|share credentials|verify identity/i.test(combined) ? 'Credential Request' : '',
      /https?:\/[^/\s]|https?:\/\/[^\s]+|www\.[^\s]+|below link|given below link|click here|login now|bit\.ly|tinyurl/i.test(combined) ? 'Direct Link Push' : '',
      /account blocked|account locked|mailbox disabled|payment declined|suspended account|verify identity|urgent|security alert|reset now|act now/i.test(combined) ? 'Urgency Or Account Panic' : '',
      (!sender || !/@/.test(sender) || (senderDomain && (/xn--/.test(senderDomain) || (senderDomain.match(/-/g) || []).length >= 2)) || /@(gmail|yahoo|outlook|hotmail)\./i.test(sender)) ? 'Sender Trust Failure' : '',
      /invoice|document|attachment|delivery|parcel|shipment|download attachment|html attachment/i.test(combined) ? 'Lure Content' : '',
      businessPhishPattern.test(combined) ? 'Billing Phish Pattern' : '',
      /aadhaar|pan card|kyc document|update kyc|verify pan|reactivate wallet/i.test(combined) ? 'KYC Request' : '',
      /apk|download app|anydesk|teamviewer|rustdesk|screen share|quicksupport|remote access/i.test(combined) ? 'Device Takeover Push' : ''
    ], 'email');
    score = emailCombo.score;

    score = Math.min(100, score);
    if (score >= 35) {
      suggestions.push('Do not click links in the email. Visit the official website manually instead.');
      suggestions.push('Verify the sender domain carefully before responding.');
      suggestions.push('Do not open attachments or enable macros unless the sender is independently verified.');
    } else {
      suggestions.push('The email looks lower-risk, but still verify the sender before sharing any data.');
    }

    const result = {
      feature: 'emailFraud',
      featureLabel: 'Email Fraud Detection',
      type: 'email-fraud',
      target: sender || 'Email content only',
      summary: subject || 'Email fraud inspection',
      score,
      status: getStatus(score),
      comboSignals: emailCombo.comboSignals,
      issues,
      suggestions,
      createdAt: new Date().toISOString()
    };
    auth.addSearch(result, 80);
    auth.setHTML('featureResult', resultMarkup(result, 'Sender', sender || result.status.label));
    document.getElementById('emailComparisonPanel')?.classList.remove('hidden');
    charts.drawFeatureRiskComparison(document.getElementById('emailComparisonChart'), {
      result,
      recentEntries: collections.searches || [],
      featureKey: 'emailFraud',
      title: 'Email Threat Comparison',
      subtitle: 'Current email risk is compared with your recent email checks and the same cyber risk zones.',
      primaryColor: '#18e0ff',
      secondaryColor: '#3ef2b2',
      trendColor: '#8f5bff',
      emptyText: 'No previous email scans yet for trend comparison.'
    });
    auth.setHTML('emailComparisonNotes', `
      <article class="item"><div><strong>Current Verdict</strong><p>${auth.escapeHtml(result.status.label)} at ${result.score}/100</p></div></article>
      <article class="item"><div><strong>Pattern Focus</strong><p>Comparison weighs spoofed senders, phishing wording, suspicious links, and attachment bait.</p></div></article>
      <article class="item"><div><strong>Trend Reading</strong><p>The violet line shows up to five earlier email checks so you can compare this threat score against recent email activity.</p></div></article>
    `);
  }

  function bindFeaturePages() {
    bindFeatureRedirectTiles('.feature-tile[data-target], .feature-summary-card[data-target], .hub-card[data-target]');
    document.getElementById('runScanBtn')?.addEventListener('click', handleWebsiteScan);
    document.getElementById('runPaymentBtn')?.addEventListener('click', handlePaymentCheck);
    document.getElementById('runOtpDetectionBtn')?.addEventListener('click', handleOtpDetection);
    document.getElementById('runPasswordTestBtn')?.addEventListener('click', handlePasswordTest);
    document.getElementById('runPasswordSuggestionBtn')?.addEventListener('click', handlePasswordSuggestion);
    document.getElementById('runEmailFraudBtn')?.addEventListener('click', handleEmailFraud);
    const passwordInput = document.getElementById('passwordTestInput');
    if (passwordInput) {
      renderPasswordFeedback(passwordInput.value.trim());
      passwordInput.addEventListener('input', () => renderPasswordFeedback(passwordInput.value.trim()));
    }
  }

  function bindSupportForms() {
    document.getElementById('supportSubmitBtn')?.addEventListener('click', async () => {
      const nameInput = document.getElementById('supportName');
      const messageInput = document.getElementById('supportMessage');
      const name = nameInput?.value.trim();
      const message = messageInput?.value.trim();
      if (!name || !message) {
        auth.setText('supportMessageBox', 'Please enter your name and support request.');
        return;
      }
      const remote = api ? await api.submitFeedback({ name, text: message, userEmail: auth.currentEmail() }) : null;
      if (remote && remote.ok) {
        auth.setText('supportMessageBox', remote.message);
      } else {
        auth.addFeedback({ name, text: message }, 30);
        auth.setText('supportMessageBox', `Support request saved for ${name}. Our team will review it.`);
      }
      renderProfilePage();
      renderFeedbackPage();
    });

    document.getElementById('feedbackSubmitBtn')?.addEventListener('click', async () => {
      const name = document.getElementById('feedbackName')?.value.trim();
      const text = document.getElementById('feedbackText')?.value.trim();
      if (!name || !text) {
        auth.setText('feedbackPageMessage', 'Please enter your name and feedback.');
        return;
      }
      const remote = api ? await api.submitFeedback({ name, text, userEmail: auth.currentEmail() }) : null;
      if (remote && remote.ok) {
        auth.setText('feedbackPageMessage', remote.message);
      } else {
        auth.addFeedback({ name, text }, 30);
        auth.setText('feedbackPageMessage', `Support request saved for ${name}. Our team will review it.`);
      }
      renderProfilePage();
      renderFeedbackPage();
    });

    document.getElementById('complaintSubmitBtn')?.addEventListener('click', async () => {
      const target = document.getElementById('complaintTarget').value.trim();
      const description = document.getElementById('complaintDescription').value.trim();
      const email = document.getElementById('complaintEmail').value.trim();
      if (!target || !description || !email) {
        auth.setText('complaintPageMessage', 'Please complete all complaint fields.');
        return;
      }
      const remote = api ? await api.submitComplaint({ target, description, email, userEmail: auth.currentEmail() }) : null;
      if (remote && remote.ok) {
        auth.setText('complaintPageMessage', remote.message);
      } else {
        auth.addComplaint({ target, description, email }, 40);
        auth.setText('complaintPageMessage', 'Complaint submitted and linked to your account history.');
      }
      renderProfilePage();
      renderComplaintPage();
    });
  }

  function renderAdminMarkup(payload) {
    const users = payload.accounts || [];
    const searches = payload.searches || [];
    const complaints = payload.complaints || [];
    const loginEvents = payload.loginEvents || [];
    const activityLog = payload.activityLog || [];
    const dangerousSites = payload.dangerousSites || [];
    const stats = charts.getStats(searches);
    const websiteRiskCounts = payload.websiteRiskCounts || {
      safe: searches.filter((entry) => entry.feature === 'scan' && entry.status?.label === 'Safe').length,
      suspicious: searches.filter((entry) => entry.feature === 'scan' && entry.status?.label === 'Suspicious').length,
      dangerous: searches.filter((entry) => entry.feature === 'scan' && entry.status?.label === 'Dangerous').length
    };
    const feedback = payload.feedback || [];
    const mostSearchedWebsites = payload.mostSearchedWebsites || [];
    const dailyActivity = payload.dailyActivity || [];
    const moderateSites = payload.moderateSites || [];
    const safeSites = payload.safeSites || [];
    const activityTimeline = payload.activityTimeline || [];
    const riskTimeline = Array.from(
      searches.reduce((map, entry) => {
        if (entry.feature !== 'scan') return map;
        const day = new Date(entry.createdAt).toLocaleDateString('en-CA');
        if (!map.has(day)) {
          map.set(day, { label: day.slice(5), safe: 0, suspicious: 0, dangerous: 0 });
        }
        const bucket = map.get(day);
        if (entry.status?.label === 'Dangerous') bucket.dangerous += 1;
        else if (entry.status?.label === 'Suspicious') bucket.suspicious += 1;
        else bucket.safe += 1;
        return map;
      }, new Map()).values()
    ).slice(-6);
    const peakActivity = dailyActivity.reduce((best, item) => (item.count > (best.count || 0) ? item : best), dailyActivity[0] || { day: 'N/A', count: 0 });
    const topSearch = mostSearchedWebsites[0] || null;
    const complaintRate = searches.length ? Math.round((complaints.length / searches.length) * 100) : 0;
    const featureUsage = [
      { label: 'Login', value: loginEvents.length },
      { label: 'Searches', value: searches.length },
      { label: 'Danger', value: stats.dangerous },
      { label: 'Complaints', value: complaints.length },
      { label: 'Feedback', value: feedback.length },
      { label: 'Users', value: users.length }
    ];
    const byFeature = ['Website Scan', 'Payment Identification', 'Fake OTP Detection', 'Password Security Test', 'Strong Password Suggestion', 'Email Fraud Detection'].map((label) => ({
      label: label.split(' ')[0],
      value: searches.filter((entry) => entry.featureLabel === label).length
    }));
    const radarItems = [
      { label: 'Threat', value: searches.length ? Math.round((stats.dangerous / searches.length) * 100) : 0 },
      { label: 'Engage', value: users.length ? Math.min(100, Math.round((searches.length / Math.max(users.length, 1)) * 18)) : 0 },
      { label: 'Reports', value: complaintRate },
      { label: 'Feedback', value: searches.length ? Math.min(100, Math.round((feedback.length / Math.max(searches.length, 1)) * 100)) : 0 },
      { label: 'Logins', value: users.length ? Math.min(100, Math.round((loginEvents.length / Math.max(users.length, 1)) * 25)) : 0 },
      { label: 'Coverage', value: Math.min(100, byFeature.filter((item) => item.value > 0).length * 16) }
    ];
    const hasValues = (items, key = 'value') => Array.isArray(items) && items.some((item) => Number(item?.[key] || 0) > 0);
    const hasTimelineValues = Array.isArray(activityTimeline)
      && activityTimeline.some((item) => (item.logins || 0) + (item.searches || 0) + (item.complaints || 0) + (item.feedback || 0) > 0);
    const hasRiskTimelineValues = Array.isArray(riskTimeline)
      && riskTimeline.some((item) => (item.safe || 0) + (item.suspicious || 0) + (item.dangerous || 0) > 0);
    const renderCanvas = (id, width, height, shouldShow) => shouldShow ? `<canvas id="${id}" width="${width}" height="${height}"></canvas>` : '';
    const renderChartRows = (items, emptyText, suffix) => {
      if (!items.length) return `<div class="chart-fallback-empty">${auth.escapeHtml(emptyText)}</div>`;
      return `<div class="chart-fallback-list">${items.map((item) => `
        <article class="chart-fallback-row">
          <div>
            <strong>${auth.escapeHtml(item.label)}</strong>
            <small>${auth.escapeHtml(item.detail || 'Tracked metric')}</small>
          </div>
          <span>${auth.escapeHtml(String(item.value))}${suffix || ''}</span>
        </article>
      `).join('')}</div>`;
    };
    const chartInsightMap = {
      adminPie: {
        headline: 'Risk Distribution',
        body: 'This chart shows how stored scan activity is split between safe, suspicious, and dangerous results.',
        bullets: [
          'Use it to see whether platform traffic is mostly healthy or trending toward abuse.',
          'A larger dangerous share usually means users are encountering more high-risk targets.'
        ]
      },
      adminBar: {
        headline: 'Platform Activity',
        body: 'This compares the scale of key platform actions like logins, searches, complaints, and feedback.',
        bullets: [
          'If searches rise much faster than complaints, users may be checking many targets but reporting few.',
          'If complaints rise with danger counts, threat exposure may be turning into real user pain.'
        ]
      },
      adminRadar: {
        headline: 'Security Posture Radar',
        body: 'This radar condenses engagement, threats, reporting, feedback, and feature coverage into one monitoring surface.',
        bullets: [
          'A spiky radar means some platform areas are strong while others need attention.',
          'Balanced coverage usually suggests users are spreading activity across the full product.'
        ]
      },
      adminRiskStacked: {
        headline: 'Daily Website Risk Stack',
        body: 'This stacks safe, suspicious, and dangerous website events day by day so you can compare trend shape, not just totals.',
        bullets: [
          'A growing red layer means dangerous website activity is increasing over time.',
          'A wider cyan layer usually means more normal or low-risk website checks.'
        ]
      },
      featureBar: {
        headline: 'Feature Usage',
        body: 'This shows which security modules users open most often after they log in.',
        bullets: [
          'Heavy usage around one feature can reveal what worries users most.',
          'Low usage on important features may mean discoverability or trust needs improvement.'
        ]
      },
      searchFrequencyBar: {
        headline: 'Most Searched Websites',
        body: 'This highlights the most repeatedly checked targets across stored backend scans.',
        bullets: [
          'Repeated searches can point to an active campaign, rumor, or high-profile suspicious domain.',
          'Watch for one target suddenly dominating the chart.'
        ]
      },
      dailyActivityBar: {
        headline: 'Daily Activity',
        body: 'This tracks overall backend activity intensity by day.',
        bullets: [
          'Use spikes to identify high-interest or high-threat days.',
          'Pair this with complaint and danger trends to spot meaningful surges.'
        ]
      },
      activityTimelineChart: {
        headline: 'Activity Timeline',
        body: 'This trend chart compares how logins, searches, complaints, and feedback move over time.',
        bullets: [
          'If complaints climb after searches climb, users may be encountering more risky content.',
          'If feedback climbs with usage, your support and product loops are active.'
        ]
      }
    };

    auth.setHTML('adminDashboardContent', `
      <section class="admin-overview-band">
        <article class="admin-spotlight">
          <small>Threat Pulse</small>
          <strong>${websiteRiskCounts.dangerous} high-risk website events</strong>
          <p>${websiteRiskCounts.dangerous > 0 ? 'Dangerous scans are present in your platform history and deserve active monitoring.' : 'No high-risk website scans are currently dominating the platform history.'}</p>
        </article>
        <article class="admin-spotlight">
          <small>Search Leader</small>
          <strong>${auth.escapeHtml(topSearch ? topSearch.target : 'No repeated target yet')}</strong>
          <p>${topSearch ? `${topSearch.count} repeated searches recorded from users.` : 'User search traffic is still too small for a clear pattern leader.'}</p>
        </article>
        <article class="admin-spotlight">
          <small>Peak Activity</small>
          <strong>${auth.escapeHtml(peakActivity.day)} • ${peakActivity.count}</strong>
          <p>Highest recorded combined platform activity day based on your saved backend analytics.</p>
        </article>
        <article class="admin-spotlight">
          <small>Complaint Pressure</small>
          <strong>${complaintRate}% of searches</strong>
          <p>Complaint-to-search ratio helps show whether risky activity is turning into actual user reports.</p>
        </article>
      </section>
      <div class="metric-grid admin-metrics">
        <article class="metric"><span>Total accounts</span><strong>${users.length}</strong></article>
        <article class="metric"><span>Total logins</span><strong>${loginEvents.length}</strong></article>
        <article class="metric"><span>Total searches</span><strong>${searches.length}</strong></article>
        <article class="metric"><span>Total complaints</span><strong>${complaints.length}</strong></article>
        <article class="metric"><span>Total feedback</span><strong>${feedback.length}</strong></article>
        <article class="metric"><span>Website safe / moderate / danger</span><strong>${websiteRiskCounts.safe} / ${websiteRiskCounts.suspicious} / ${websiteRiskCounts.dangerous}</strong></article>
      </div>
      <section class="chart-detail-panel" id="adminChartInsight">
        <div class="card-head">
          <div>
            <h3>Chart Insight Panel</h3>
            <p class="chart-subtitle">Click any chart bar, slice, or point to pin it and see what that data means.</p>
          </div>
          <span class="chart-badge">Insight Lens</span>
        </div>
        <div class="chart-detail-body">
          <article class="chart-detail-main">
            <small>Focused Area</small>
            <strong id="adminChartInsightTitle">Admin analytics overview</strong>
            <p id="adminChartInsightText">Select a chart element to inspect the meaning behind that metric in the same cyber theme instead of reading raw numbers only.</p>
          </article>
          <div class="chart-detail-meta">
            <article>
              <span>Selected Metric</span>
              <strong id="adminChartInsightMetric">Nothing pinned yet</strong>
            </article>
            <article>
              <span>Why it matters</span>
              <strong id="adminChartInsightReason">Focus a chart element to unlock a quick explanation.</strong>
            </article>
          </div>
          <div class="chart-detail-points" id="adminChartInsightPoints">
            <span class="status-pill safe">Click any chart element</span>
            <span class="status-pill suspicious">Tooltip stays pinned</span>
            <span class="status-pill dangerous">Compare trend spikes</span>
          </div>
        </div>
      </section>
      <section class="admin-flow">
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Risk Distribution</h3><p class="chart-subtitle">Website safety mix across all stored scan activity.</p></div><span class="chart-badge">Neon Threat Map</span></div>${renderCanvas('adminPie', 360, 220, stats.total > 0)}</article>
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Platform Activity</h3><p class="chart-subtitle">Overall movement across users, logins, searches, complaints, and feedback.</p></div><span class="chart-badge">Operations View</span></div>${renderCanvas('adminBar', 520, 200, hasValues(featureUsage))}${renderChartRows(featureUsage.map((item) => ({ ...item, detail: 'Live platform count' })), 'No platform activity available yet.')}</article>
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Security Posture Radar</h3><p class="chart-subtitle">Compact view of threat pressure, reporting, engagement, and feature coverage.</p></div><span class="chart-badge">Pulse Radar</span></div>${renderCanvas('adminRadar', 520, 260, hasValues(radarItems))}</article>
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Daily Website Risk Stack</h3><p class="chart-subtitle">Safe, suspicious, and dangerous website events stacked by day.</p></div><span class="chart-badge">Risk Layers</span></div>${renderCanvas('adminRiskStacked', 520, 220, hasRiskTimelineValues)}${renderChartRows(riskTimeline.map((item) => ({ label: item.label, value: item.safe + item.suspicious + item.dangerous, detail: `Safe ${item.safe} • Suspicious ${item.suspicious} • Dangerous ${item.dangerous}` })), 'No daily website-risk data available yet.')}</article>
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Feature Usage</h3><p class="chart-subtitle">Which modules users touch most often after login.</p></div><span class="chart-badge">Module Load</span></div>${renderCanvas('featureBar', 520, 160, hasValues(byFeature))}${renderChartRows(byFeature.map((item) => ({ ...item, detail: 'Saved usage count' })), 'No feature usage recorded yet.')}</article>
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Most Searched Websites</h3><p class="chart-subtitle">Repeated lookup targets that may signal user concern or active abuse.</p></div><span class="chart-badge">Hot Targets</span></div>${renderCanvas('searchFrequencyBar', 520, 160, hasValues(mostSearchedWebsites, 'count'))}${renderChartRows(mostSearchedWebsites.map((item) => ({ label: item.target || 'Unknown target', value: item.count || 0, detail: 'Repeated lookup count' })), 'No repeated website searches have been recorded yet.')}</article>
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Daily Activity</h3><p class="chart-subtitle">Daily backend activity intensity across the saved timeline.</p></div><span class="chart-badge">Traffic Tempo</span></div>${renderCanvas('dailyActivityBar', 520, 170, hasValues(dailyActivity, 'count'))}${renderChartRows(dailyActivity.map((item) => ({ label: item.day || 'Unknown day', value: item.count || 0, detail: 'Combined daily events' })), 'No daily activity has been recorded yet.')}</article>
        <article class="list-card"><div class="card-head"><h3>Most Dangerous Sites</h3></div><div class="list">${dangerousSites.slice(0, 6).map((entry) => `<article class="item"><div><strong>${auth.escapeHtml(entry.target)}</strong><p>${auth.escapeHtml(entry.summary || '')}</p></div><span class="status-pill dangerous">${entry.score}</span></article>`).join('') || '<div class="note">No dangerous sites detected yet.</div>'}</div></article>
        <article class="list-card"><div class="card-head"><h3>Moderate Websites</h3></div><div class="list">${moderateSites.slice(0, 6).map((entry) => `<article class="item"><div><strong>${auth.escapeHtml(entry.target)}</strong><p>${auth.escapeHtml(entry.summary || '')}</p></div><span class="status-pill suspicious">${entry.score}</span></article>`).join('') || '<div class="note">No moderate-risk websites detected yet.</div>'}</div></article>
        <article class="list-card"><div class="card-head"><h3>Safer Websites</h3></div><div class="list">${safeSites.slice(0, 6).map((entry) => `<article class="item"><div><strong>${auth.escapeHtml(entry.target)}</strong><p>${auth.escapeHtml(entry.summary || '')}</p></div><span class="status-pill safe">${entry.score}</span></article>`).join('') || '<div class="note">No safer websites detected yet.</div>'}</div></article>
        <article class="list-card"><div class="card-head"><h3>All Account Details</h3></div><div class="list">${users.map((user) => `<article class="item"><div><strong>${auth.escapeHtml(user.name)}</strong><p>${auth.escapeHtml(user.email)}</p><small>Created: ${user.createdAt ? auth.formatDate(user.createdAt, true) : 'N/A'}</small><small>Last login: ${user.lastLoginAt ? auth.formatDate(user.lastLoginAt, true) : 'No login yet'}</small><small>Searches: ${user.totalSearches || 0} • Complaints: ${user.totalComplaints || 0} • Feedback: ${user.totalFeedback || 0}</small><small>Recovery: ${auth.escapeHtml(user.resetMethod || 'Email verification code')}</small></div><span class="status-pill safe">Ready</span></article>`).join('') || '<div class="note">No users yet.</div>'}</div></article>
        <article class="list-card"><div class="card-head"><h3>Website Activities</h3></div><div class="list">${activityLog.slice(0, 10).map((entry) => `<article class="item"><div><strong>${auth.escapeHtml(entry.type)}</strong><p>${auth.escapeHtml(entry.detail)}</p><small>${auth.formatDate(entry.createdAt, true)} • ${auth.escapeHtml(entry.userEmail)}</small></div></article>`).join('') || '<div class="note">No activity tracked yet.</div>'}</div></article>
        <article class="list-card"><div class="card-head"><h3>Recent Complaints</h3></div><div class="list">${complaints.slice(0, 8).map((item) => `<article class="item"><div><strong>${auth.escapeHtml(item.target)}</strong><p>${auth.escapeHtml(item.description)}</p><small>${auth.escapeHtml(item.email)} • ${auth.formatDate(item.createdAt, true)}</small></div></article>`).join('') || '<div class="note">No complaints yet.</div>'}</div></article>
        <article class="list-card"><div class="card-head"><h3>Recent Feedback</h3></div><div class="list">${feedback.slice(0, 8).map((item) => `<article class="item"><div><strong>${auth.escapeHtml(item.name)}</strong><p>${auth.escapeHtml(item.text)}</p><small>${auth.escapeHtml(item.userEmail)} • ${auth.formatDate(item.createdAt, true)}</small></div></article>`).join('') || '<div class="note">No feedback yet.</div>'}</div></article>
      </section>
      <div class="layout" style="margin-top:18px;">
        <article class="chart-card chart-card-rich"><div class="card-head"><div><h3>Login / Scan / Complaint / Feedback Trends</h3><p class="chart-subtitle">Multi-line timeline showing how platform activity evolves day by day.</p></div><span class="chart-badge">Trend Engine</span></div>${renderCanvas('activityTimelineChart', 1060, 210, hasTimelineValues)}${renderChartRows(activityTimeline.map((item) => ({ label: item.day || 'Unknown day', value: (item.logins || 0) + (item.searches || 0) + (item.complaints || 0) + (item.feedback || 0), detail: `L ${item.logins || 0} • S ${item.searches || 0} • C ${item.complaints || 0} • F ${item.feedback || 0}` })), 'No timeline activity is stored yet.')}</article>
      </div>
    `);
    charts.drawThreatPie(document.getElementById('adminPie'), stats);
    charts.drawBarChart(document.getElementById('adminBar'), featureUsage);
    charts.drawRadarChart(document.getElementById('adminRadar'), radarItems);
    charts.drawStackedRiskBars(document.getElementById('adminRiskStacked'), riskTimeline);
    charts.drawBarChart(document.getElementById('featureBar'), byFeature, '#3ef2b2');
    charts.drawBarChart(document.getElementById('searchFrequencyBar'), mostSearchedWebsites.map((item) => ({ label: item.target.length > 12 ? item.target.slice(0, 12) : item.target, value: item.count })), '#12e6ff');
    charts.drawBarChart(document.getElementById('dailyActivityBar'), dailyActivity.map((item) => ({ label: item.day.slice(5), value: item.count })), '#ffd166');
    charts.drawMultiLineTrend(
      document.getElementById('activityTimelineChart'),
      [
        { label: 'Logins', color: '#18e0ff', values: activityTimeline.map((item) => item.logins || 0) },
        { label: 'Searches', color: '#3ef2b2', values: activityTimeline.map((item) => item.searches || 0) },
        { label: 'Complaints', color: '#ffd166', values: activityTimeline.map((item) => item.complaints || 0) },
        { label: 'Feedback', color: '#ff5a7a', values: activityTimeline.map((item) => item.feedback || 0) }
      ],
      activityTimeline.map((item) => item.day)
    );

    if (window.__adminChartFocusHandler) {
      window.removeEventListener('cybershield:chart-focus', window.__adminChartFocusHandler);
    }
    window.__adminChartFocusHandler = (event) => {
      const detail = event.detail || {};
      const insight = chartInsightMap[detail.canvasId] || {
        headline: detail.title || 'Chart Insight',
        body: 'This selected metric gives you a focused view of what the chosen chart element represents.',
        bullets: [
          'Compare this value with nearby bars, slices, or points for context.',
          'Use repeated clicks across charts to build a fuller picture of platform activity.'
        ]
      };
      auth.setText('adminChartInsightTitle', insight.headline);
      auth.setText('adminChartInsightMetric', detail.label || 'Nothing pinned yet');
      auth.setText('adminChartInsightText', detail.label ? `${detail.label}. ${insight.body}` : 'Select a chart element to inspect the meaning behind that metric in the same cyber theme instead of reading raw numbers only.');
      auth.setText('adminChartInsightReason', detail.subtitle || insight.body);
      auth.setHTML('adminChartInsightPoints', (insight.bullets || []).map((item, index) => `
        <span class="status-pill ${index === 0 ? 'safe' : index === 1 ? 'suspicious' : 'dangerous'}">${auth.escapeHtml(item)}</span>
      `).join(''));
    };
    window.addEventListener('cybershield:chart-focus', window.__adminChartFocusHandler);
  }

  async function renderAdminPage() {
    if (!document.getElementById('adminDashboardPage')) return;
    const state = auth.getState();
    if (!state.adminUnlocked || !state.adminToken) {
      auth.setHTML('adminDashboardContent', '<div class="note">Admin access is locked. Please login with your private admin email and password.</div>');
      return;
    }
    const remote = api ? await api.getAdminStats() : null;
    if (remote && remote.ok && remote.stats) {
      renderAdminMarkup({
        accounts: remote.stats.accounts || [],
        searches: remote.stats.searches || [],
        complaints: remote.stats.complaints || [],
        feedback: remote.stats.feedback || [],
        loginEvents: remote.stats.loginEvents || [],
        activityLog: remote.stats.activityLog || [],
        dangerousSites: remote.stats.dangerousSites || [],
        moderateSites: remote.stats.moderateSites || [],
        safeSites: remote.stats.safeSites || [],
        websiteRiskCounts: remote.stats.websiteRiskCounts || {},
        mostSearchedWebsites: remote.stats.mostSearchedWebsites || [],
        dailyActivity: remote.stats.dailyActivity || [],
        activityTimeline: remote.stats.activityTimeline || []
      });
      return;
    }
    auth.setAdminSession(null);
    auth.setHTML('adminDashboardContent', '<div class="note dangerous">Admin session expired or backend authorization failed. Please login again.</div>');
  }

  document.addEventListener('DOMContentLoaded', () => {
    renderPageHeaderAuth();
    bindAuthPages();
    bindFeaturePages();
    bindBackLinks();
    bindLogout();
    bindSupportForms();
    renderSupportTabs();
    renderFeaturesPage();
    renderProfilePage();
    renderHistoryPage();
    renderComplaintPage();
    renderFeedbackPage();
    renderFeatureDashboard();
    renderReportPage();
    renderAdminPage();
  });
})();
