(function () {
  const OTP_KEYWORDS = ['otp', 'urgent', 'verify', 'click now', 'click here', 'secure', 'account', 'expired'];
  const PAYMENT_WORDS = ['lottery', 'reward', 'refund', 'claim', 'winner', 'gift', 'cashback', 'kyc', 'blocked', 'support', 'helpline', 'apk', 'verify'];
  const SHORTENERS = ['bit.ly', 'tinyurl', 't.co', 'rebrand.ly'];

  function getStatus(score, prefix) {
    if (score >= 70) return { label: 'Dangerous', className: `${prefix || ''}dangerous` };
    if (score >= 35) return { label: 'Suspicious', className: `${prefix || ''}suspicious` };
    return { label: 'Safe', className: `${prefix || ''}safe` };
  }

  function analyzePaymentValue(upiId, message, options) {
    const prefix = options && options.classPrefix ? options.classPrefix : '';
    const cleanUpi = String(upiId || '').trim();
    const cleanMessage = String(message || '').trim();
    if (!cleanUpi && !cleanMessage) return { error: 'Enter a UPI ID or payment message to analyze.' };

    const lowered = cleanMessage.toLowerCase();
    const issues = [];
    const suggestions = [];
    const comboSignals = [];
    let structureScore = 0;
    let keywordScore = 0;
    let lengthScore = 0;

    const riskyHits = PAYMENT_WORDS.filter((word) => lowered.includes(word) && word !== 'verify');
    const hasShortLink = SHORTENERS.some((word) => lowered.includes(word));
    const hasHttp = /http:\/\//i.test(cleanMessage);
    const hasAnyLink = /https?:\/\/|www\./i.test(cleanMessage);
    const hasRemoteAccess = /(anydesk|teamviewer|rustdesk|quicksupport|screen share|share screen|download app|apk)/i.test(cleanMessage);
    const hasSecretRequest = /(upi pin|mpin|cvv|card number|password|share pin)/i.test(cleanMessage);
    const hasUrgency = /\b(urgent|immediately|now|final warning|within 10 minutes|right away)\b/i.test(cleanMessage);
    const hasMoneyBait = /(lottery|reward|winner|gift|cashback|refund approved|claim amount)/i.test(cleanMessage);
    const hasCollectRequest = /(collect request|scan to receive|pay to receive|send 1 rupee to verify)/i.test(cleanMessage);
    const hasOddUpi = cleanUpi && !/^[\w.-]{2,}@[a-z]{2,}$/i.test(cleanUpi);
    const hasPromoUpi = cleanUpi && /(cash|reward|gift|loan|refund|winner|\d{8,})/i.test(cleanUpi);

    if (hasOddUpi) {
      structureScore += 18;
      issues.push('The UPI ID format looks unusual or incomplete.');
    }

    if (hasPromoUpi) {
      structureScore += 16;
      issues.push('The UPI ID uses promotional or anonymous naming patterns often seen in scams.');
      comboSignals.push('Suspicious UPI Pattern');
    }

    if (hasHttp) {
      structureScore += 20;
      issues.push('The message contains a non-HTTPS link.');
      comboSignals.push('Non-HTTPS Link');
    }

    if (hasShortLink) {
      structureScore += 24;
      issues.push('The message contains a shortened URL that hides the real destination.');
      comboSignals.push('Shortened URL');
    }

    if (hasAnyLink && cleanMessage.length > 140) {
      lengthScore += 12;
      issues.push('The message is long and link-heavy, which can hide scam instructions.');
    } else if (cleanMessage.length > 90) {
      lengthScore += 6;
      issues.push('The message length is higher than a normal banking alert and deserves review.');
    }

    if (riskyHits.length) {
      keywordScore += Math.min(28, riskyHits.length * 6);
      issues.push(`Suspicious payment-fraud keywords detected: ${riskyHits.join(', ')}.`);
      comboSignals.push('Risky Keywords');
    }

    if (hasSecretRequest) {
      keywordScore += 24;
      issues.push('The message asks for secret payment credentials that real support should never request.');
      comboSignals.push('Credential Request');
    }

    if (hasUrgency) {
      keywordScore += 14;
      issues.push('The message uses urgency pressure to make you act quickly.');
      comboSignals.push('Urgency Pressure');
    }

    if (hasMoneyBait) {
      keywordScore += 16;
      issues.push('The message uses reward, refund, or winning language to attract attention.');
      comboSignals.push('Reward Bait');
    }

    if (hasCollectRequest) {
      keywordScore += 28;
      issues.push('The message may be tricking you into paying money to receive money.');
      comboSignals.push('Collect Request Trick');
    }

    if (hasRemoteAccess) {
      keywordScore += 24;
      issues.push('The message asks for app installation or device access, which is a major scam warning.');
      comboSignals.push('Remote Access Push');
    }

    let score = structureScore + keywordScore + lengthScore;
    if (comboSignals.length >= 4) {
      score += 12;
      issues.push('Several payment-fraud signals appeared together, increasing scam confidence.');
    } else if (comboSignals.length >= 3) {
      score += 8;
      issues.push('Multiple suspicious payment signals appeared together.');
    }

    score = Math.max(0, Math.min(100, score));
    const status = getStatus(score, prefix);
    const authenticity = score >= 35 ? 'Possibly Fake' : 'Likely Safe';

    if (!issues.length) {
      suggestions.push('No strong fraud signals were detected, but still verify the sender inside your official banking or UPI app.');
    } else {
      suggestions.push('Verify payment requests only from the official app or website you open yourself.');
      suggestions.push('Never approve collect requests or share UPI PIN, CVV, or remote-access permissions.');
    }

    return {
      feature: 'payment',
      featureLabel: 'Payment Identification',
      type: 'payment',
      input: cleanUpi || cleanMessage,
      target: cleanUpi || 'Payment message only',
      summary: cleanUpi || cleanMessage.slice(0, 70) || 'Payment message only',
      score,
      status,
      authenticity,
      scamCategory: status.label === 'Safe' ? 'Normal Payment Message' : 'Possible Payment Fraud',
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

  function analyzeOtpValue(message, options) {
    const prefix = options && options.classPrefix ? options.classPrefix : '';
    const cleanMessage = String(message || '').trim();
    if (!cleanMessage) return { error: 'Enter the OTP message to analyze.' };

    const lowered = cleanMessage.toLowerCase();
    const issues = [];
    const suggestions = [];
    const comboSignals = [];
    let structureScore = 0;
    let keywordScore = 0;
    let lengthScore = 0;

    const otpHits = OTP_KEYWORDS.filter((word) => lowered.includes(word));
    const hasOtp = lowered.includes('otp');
    const hasUrgency = /(urgent|immediately|now|final warning|limited time|expire|expired|right away)/i.test(cleanMessage);
    const hasVerify = /(verify|confirm|validate|authenticate|secure account|account blocked)/i.test(cleanMessage);
    const hasClickPrompt = /(click now|click here|tap here|open link|visit now)/i.test(cleanMessage);
    const hasShortLink = SHORTENERS.some((word) => lowered.includes(word));
    const hasHttp = /http:\/\//i.test(cleanMessage);
    const hasAnyLink = /https?:\/\/|www\./i.test(cleanMessage);
    const hasCredentialAsk = /(share otp|send otp|tell otp|reply with otp|forward otp)/i.test(cleanMessage);
    const hasBrandPressure = /(bank|wallet|account|payment|upi|delivery|kyc)/i.test(cleanMessage);

    if (hasHttp) {
      structureScore += 20;
      issues.push('The OTP message contains a non-HTTPS link.');
      comboSignals.push('Non-HTTPS Link');
    }

    if (hasShortLink) {
      structureScore += 24;
      issues.push('The OTP message contains a shortened URL that hides the real destination.');
      comboSignals.push('Shortened URL');
    }

    if (hasAnyLink && cleanMessage.length > 120) {
      lengthScore += 12;
      issues.push('The OTP message is unusually long and includes a link, which is suspicious.');
    } else if (cleanMessage.length > 80) {
      lengthScore += 6;
      issues.push('The OTP message is longer than a standard login or banking OTP alert.');
    }

    if (otpHits.length) {
      keywordScore += Math.min(30, otpHits.length * 7);
      issues.push(`OTP scam keywords detected: ${otpHits.join(', ')}.`);
      comboSignals.push('OTP Keywords');
    }

    if (hasOtp && hasUrgency) {
      keywordScore += 18;
      issues.push('The message mixes OTP language with urgency pressure.');
      comboSignals.push('Urgency Pressure');
    }

    if (hasOtp && hasVerify) {
      keywordScore += 20;
      issues.push('The message forces you to verify or confirm an OTP-related action.');
      comboSignals.push('Forced Verification');
    }

    if (hasOtp && hasClickPrompt) {
      keywordScore += 20;
      issues.push('The message pushes you to click a link during an OTP flow.');
      comboSignals.push('Click Prompt');
    }

    if (hasCredentialAsk) {
      keywordScore += 24;
      issues.push('The message asks you to share or forward the OTP, which is a strong scam indicator.');
      comboSignals.push('OTP Sharing Request');
    }

    if (hasBrandPressure) {
      keywordScore += 10;
      issues.push('The message uses account, bank, wallet, or UPI pressure wording.');
    }

    let score = structureScore + keywordScore + lengthScore;
    if (comboSignals.length >= 4) {
      score += 12;
      issues.push('Several OTP scam traits were detected together, which strongly suggests a fake OTP attempt.');
    } else if (comboSignals.length >= 3) {
      score += 8;
      issues.push('Multiple suspicious OTP scam traits were detected together.');
    }

    score = Math.max(0, Math.min(100, score));
    const status = getStatus(score, prefix);
    const authenticity = score >= 35 ? 'Possibly Fake' : 'Likely Safe';
    const warningMessage = score >= 35
      ? 'Warning: Suspicious OTP Scam detected. Do not share OTPs, verify links, or click urgent messages.'
      : '';

    if (!issues.length) {
      suggestions.push('This OTP message looks lower risk, but only trust OTPs you requested yourself.');
    } else {
      suggestions.push('Never share an OTP with anyone over call, chat, or message.');
      suggestions.push('Do not click links in OTP messages. Open the official app or website yourself.');
      suggestions.push('If you did not request the OTP, ignore it and secure your account.');
    }

    return {
      feature: 'otpDetection',
      featureLabel: 'Fake OTP Detection',
      type: 'otp-detection',
      input: cleanMessage,
      target: 'OTP message',
      summary: cleanMessage.slice(0, 70),
      score,
      status,
      authenticity,
      scamCategory: score >= 35 ? 'Suspicious OTP Scam' : 'Likely Genuine OTP',
      warningMessage,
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

  window.CSFraud = { analyzePaymentValue, analyzeOtpValue };
})();
