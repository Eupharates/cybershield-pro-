(function () {
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly'];
  const RISKY_TLDS = ['zip', 'top', 'xyz', 'click', 'work', 'shop', 'live'];
  const KEYWORDS = ['login', 'verify', 'otp', 'bank', 'secure', 'update', 'reward', 'claim', 'support', 'wallet', 'password'];

  function getStatus(score, prefix) {
    if (score >= 70) return { label: 'Dangerous', className: `${prefix || ''}dangerous` };
    if (score >= 35) return { label: 'Suspicious', className: `${prefix || ''}suspicious` };
    return { label: 'Safe', className: `${prefix || ''}safe` };
  }

  function normalizeUrl(rawUrl) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return '';
    return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  }

  function isRandomSegment(value) {
    return /[a-z0-9]{12,}/i.test(value) || /(?:[a-z]+\d+[a-z\d]*|\d+[a-z]+[a-z\d]*){2,}/i.test(value);
  }

  function analyzeUrlValue(rawUrl, options) {
    const prefix = options && options.classPrefix ? options.classPrefix : '';
    const rawInput = String(rawUrl || '').trim();
    const input = normalizeUrl(rawInput);
    if (!input) return { error: 'Please enter a website URL to analyze.' };

    let parsed;
    try {
      parsed = new URL(input);
    } catch (error) {
      return { error: 'That URL format looks invalid. Try something like https://example.com.' };
    }

    const hostname = parsed.hostname.toLowerCase();
    const pathname = parsed.pathname.toLowerCase();
    const search = parsed.search.toLowerCase();
    const fullValue = `${hostname}${pathname}${search}`;
    const issues = [];
    const suggestions = [];
    const comboSignals = [];
    let structureScore = 0;
    let keywordScore = 0;
    let lengthScore = 0;

    const keywordHits = KEYWORDS.filter((keyword) => fullValue.includes(keyword));
    const isShortener = SHORTENERS.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
    const hasHttp = /^http:\/\//i.test(rawInput);
    const hasRawIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
    const subdomainDepth = hostname.split('.').length;
    const pathSegments = pathname.split('/').filter(Boolean);
    const randomSegments = pathSegments.filter((segment) => isRandomSegment(segment));
    const hasLongUrl = input.length >= 85;
    const hasEncodedChars = /%[0-9a-f]{2}/i.test(input);
    const hasDangerousParams = /(redirect|return|next|continue|token|session|auth|confirm)=/i.test(search);
    const riskyTld = hostname.split('.').pop();
    const brandSpoof = /(paypal|google|microsoft|amazon|bank|hdfc|icici|sbi|axis|apple|instagram|whatsapp)/i.test(hostname) && !/(paypal\.com|google\.com|microsoft\.com|amazon\.com|apple\.com|instagram\.com|whatsapp\.com|hdfcbank\.com|icicibank\.com|onlinesbi\.sbi|axisbank\.com)$/i.test(hostname);

    if (hasHttp) {
      structureScore += 30;
      issues.push('The link uses HTTP instead of HTTPS, so the connection is not securely protected.');
      suggestions.push('Avoid entering passwords or payment details on non-HTTPS pages.');
      comboSignals.push('Non-HTTPS Link');
    }

    if (isShortener) {
      structureScore += 28;
      issues.push('The URL uses a shortened link, which hides the final destination.');
      suggestions.push('Expand shortened links before opening them.');
      comboSignals.push('Shortened URL');
    }

    if (hasRawIp) {
      structureScore += 22;
      issues.push('The link uses an IP address instead of a normal domain name.');
      comboSignals.push('Raw IP Host');
    }

    if (hostname.includes('@') || input.includes('@')) {
      structureScore += 16;
      issues.push('The URL contains an @ symbol, which can mask the real destination.');
      comboSignals.push('Masked Destination');
    }

    if (subdomainDepth >= 4 || (hostname.match(/-/g) || []).length >= 2) {
      structureScore += 12;
      issues.push('The hostname is unusually deep or heavily hyphenated.');
    }

    if (brandSpoof) {
      structureScore += 18;
      issues.push('A trusted brand name appears inside an unverified domain pattern.');
      comboSignals.push('Brand Impersonation');
    }

    if (hasEncodedChars) {
      structureScore += 8;
      issues.push('Encoded URL characters can be used to hide the true destination.');
    }

    if (hasDangerousParams) {
      structureScore += 10;
      issues.push('The URL contains redirect or token-style parameters that deserve extra caution.');
    }

    if (randomSegments.length) {
      structureScore += Math.min(18, randomSegments.length * 6);
      issues.push('The path contains random-looking segments often used in phishing or tracker links.');
      comboSignals.push('Random URL Pattern');
    }

    if (hasLongUrl) {
      lengthScore += input.length >= 140 ? 22 : 14;
      issues.push('The URL is unusually long, which can hide risky folders or tracking parameters.');
      comboSignals.push('Long URL');
    } else if (input.length >= 60) {
      lengthScore += 8;
      issues.push('The URL length is moderately high and deserves a careful review.');
    }

    if (RISKY_TLDS.includes(riskyTld)) {
      structureScore += 8;
      issues.push('The top-level domain is commonly seen in disposable or low-trust links.');
    }

    if (keywordHits.length) {
      keywordScore += Math.min(28, keywordHits.length * 7);
      issues.push(`Suspicious keywords detected: ${keywordHits.join(', ')}.`);
      comboSignals.push('Risky Keywords');
    }

    if (/(verify now|click now|urgent|claim now|security alert|account blocked|update kyc|password reset)/i.test(fullValue)) {
      keywordScore += 20;
      issues.push('The URL uses pressure or account-action wording commonly found in phishing campaigns.');
      comboSignals.push('Urgency Wording');
    }

    if (/(reward|gift|lottery|winner|bonus)/i.test(fullValue) && /(login|verify|bank|wallet|payment)/i.test(fullValue)) {
      keywordScore += 18;
      issues.push('The link mixes reward bait with account or payment language.');
      comboSignals.push('Bait Mix');
    }

    let score = structureScore + keywordScore + lengthScore;
    if (comboSignals.length >= 4) {
      score += 12;
      issues.push('Several high-risk URL signals appeared together, increasing the likelihood of deception.');
    } else if (comboSignals.length >= 3) {
      score += 8;
      issues.push('Multiple suspicious URL traits appeared together.');
    }

    score = Math.max(0, Math.min(100, score));
    const status = getStatus(score, prefix);
    const authenticity = score >= 35 ? 'Possibly Fake' : 'Likely Safe';

    if (!issues.length) {
      suggestions.push('No major structural URL risks were detected, but always confirm the domain manually.');
    } else {
      suggestions.push('Open the official website manually instead of trusting links from messages or emails.');
    }

    if (score >= 70) {
      suggestions.push('Do not log in, download files, or submit payment details on this link.');
    }

    return {
      feature: 'scan',
      featureLabel: 'Website Scan',
      type: 'website',
      input: rawInput,
      target: input,
      hostname,
      summary: hostname,
      score,
      status,
      authenticity,
      confidence: score >= 70 ? 'High rule-match confidence' : score >= 35 ? 'Moderate rule-match confidence' : 'Low-risk rule match',
      comboSignals,
      riskBreakdown: {
        structure: Math.min(100, structureScore),
        keywords: Math.min(100, keywordScore),
        length: Math.min(100, lengthScore)
      },
      issues,
      suggestions,
      createdAt: new Date().toISOString()
    };
  }

  window.CSScanner = { analyzeUrlValue };
})();
