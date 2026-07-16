function getStatus(score) {
  if (score >= 70) return { label: 'Dangerous', className: 'dangerous' };
  if (score >= 35) return { label: 'Suspicious', className: 'suspicious' };
  return { label: 'Safe', className: 'safe' };
}

function normalizeUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
}

function hasAny(text, pattern) {
  return pattern.test(text || '');
}

function isLikelyLookalikeDomain(hostname, brand) {
  if (!hostname || !brand) return false;
  const compactHost = hostname.replace(/[^a-z0-9]/gi, '').toLowerCase();
  const compactBrand = brand.replace(/[^a-z0-9]/gi, '').toLowerCase();
  if (!compactHost || !compactBrand || compactHost === compactBrand) return false;
  if (!compactHost.includes(compactBrand)) return false;
  return compactHost.length - compactBrand.length <= 6;
}

function hasSuspiciousDomainPattern(hostname) {
  return /(?:login|verify|secure|support|account|wallet|bank|kyc|update|refund)[-._]?(?:center|alert|safe|help|portal|check|auth)?/i.test(hostname || '');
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
  return {
    score,
    comboSignals
  };
}

function analyzeWebsite(rawUrl) {
  const input = normalizeUrl(rawUrl);
  if (!input) return { error: 'Please enter a website URL to analyze.' };

  let parsed;
  try {
    parsed = new URL(input);
  } catch (error) {
    return { error: 'That URL format looks invalid. Try something like https://example.com.' };
  }

  const issues = [];
  const suggestions = [];
  let score = 0;
  const lowered = input.toLowerCase();
  const hostname = parsed.hostname;
  const pathname = parsed.pathname.toLowerCase();
  const search = parsed.search.toLowerCase();
  const domainParts = hostname.split('.');
  const tld = domainParts[domainParts.length - 1] || '';
  const brandWords = ['google', 'paypal', 'amazon', 'microsoft', 'apple', 'facebook', 'instagram', 'whatsapp', 'bank', 'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'pnb', 'yesbank', 'idfc', 'quickbooks', 'intuit', 'stripe', 'adobe', 'docusign', 'xero', 'zoho'];
  const trustedRoots = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'github.com', 'openai.com', 'wikipedia.org', 'gov.in', 'nic.in', 'paypal.com', 'quickbooks.com', 'intuit.com', 'stripe.com', 'adobe.com', 'docusign.net', 'xero.com', 'zoho.com', 'onlinesbi.sbi', 'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'kotak.com', 'kotakbank.com', 'pnbindia.in', 'yesbank.in', 'idfcfirstbank.com'];
  const isTrustedRoot = trustedRoots.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
  const lookalikeBrands = brandWords.filter((brand) => isLikelyLookalikeDomain(hostname, brand));

  if (parsed.protocol !== 'https:') {
    score += 25;
    issues.push('HTTPS is missing, so the connection may not be encrypted.');
    suggestions.push('Prefer websites with HTTPS before entering passwords or payment details.');
  }
  if (input.length > 75) {
    score += 12;
    issues.push('The URL is unusually long, which can hide deceptive paths.');
  }
  const keywords = ['login', 'verify', 'bank', 'secure', 'bonus', 'claim', 'wallet', 'signin', 'kyc', 'update', 'refund', 'invoice', 'parcel', 'delivery', 'support'];
  const hits = keywords.filter((word) => lowered.includes(word));
  if (hits.length) {
    score += Math.min(28, hits.length * 8);
    issues.push(`Suspicious keywords detected: ${hits.join(', ')}.`);
    suggestions.push('Verify whether the site is pressuring you for a login, bank, or KYC action.');
  }
  if (/\d+\.\d+\.\d+\.\d+/.test(hostname)) {
    score += 20;
    issues.push('The domain uses a raw IP address instead of a trusted brand domain.');
  }
  if (hostname.startsWith('www-') || hostname.includes('--')) {
    score += 10;
    issues.push('The hostname uses odd separators that are often seen in cloned or deceptive domains.');
  }
  if (/xn--/.test(hostname)) {
    score += 18;
    issues.push('The domain uses punycode encoding, which is sometimes used for lookalike phishing domains.');
  }
  if ((hostname.match(/-/g) || []).length >= 2 || hostname.split('.').length > 3) {
    score += 10;
    issues.push('The domain pattern looks unusually complex and could be phishing.');
  }
  if (/@/.test(input)) {
    score += 16;
    issues.push('The URL contains an @ symbol, which can hide the real destination.');
  }
  if (/%40|%2f|%5c|%2e/i.test(input)) {
    score += 10;
    issues.push('The URL uses encoded characters that can disguise its true path or destination.');
  }
  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    score += 10;
    issues.push('The website uses an uncommon port number, which is unusual for standard public login pages.');
  }
  if (pathname.length > 40 || pathname.split('/').filter(Boolean).length >= 4) {
    score += 8;
    issues.push('The path structure is unusually deep or long, which can hide deceptive pages.');
  }
  if (/\b(login|signin|account|verify|password|otp|wallet|payment)\b/.test(`${pathname} ${search}`)) {
    score += 12;
    issues.push('The page path asks for sensitive account or payment actions.');
  }
  if (/\b(login|signin|verify|secure|update|password)\b/.test(pathname) && /\.(php|html|aspx?)$/i.test(pathname)) {
    score += 12;
    issues.push('The path combines credential prompts with file-style landing pages often used in phishing kits.');
  }
  if (/redirect=|return=|next=|continue=|token=|session=/.test(search)) {
    score += 10;
    issues.push('The URL contains redirect or token-style parameters that deserve extra caution.');
  }
  if ((search.match(/=/g) || []).length >= 4) {
    score += 8;
    issues.push('The URL contains many query parameters, which can be used to conceal tracking or redirect behavior.');
  }
  if (/[^\x00-\x7F]/.test(hostname)) {
    score += 15;
    issues.push('The domain contains unusual unicode characters that can imitate trusted names.');
  }
  if (tld.length > 5 || ['zip', 'top', 'xyz', 'click', 'gq', 'work', 'fit'].includes(tld)) {
    score += 8;
    issues.push('The top-level domain is less common for trusted sign-in or payment pages.');
  }
  const suspiciousBrandMix = brandWords.filter((brand) => lowered.includes(brand)).length;
  if (suspiciousBrandMix >= 2) {
    score += 18;
    issues.push('The URL mixes multiple brand or bank references, which can be a phishing sign.');
  }
  const brandInSubdomain = brandWords.some((brand) => hostname.includes(`${brand}.`) || hostname.startsWith(`${brand}-`) || hostname.includes(`-${brand}`));
  if (brandInSubdomain && !isTrustedRoot) {
    score += 15;
    issues.push('A trusted brand name appears inside an unverified domain pattern, which is a common phishing tactic.');
  }
  if (lookalikeBrands.length && !isTrustedRoot) {
    score += Math.min(24, 12 + (lookalikeBrands.length * 4));
    issues.push(`The domain resembles trusted brand text (${lookalikeBrands.slice(0, 3).join(', ')}), which may indicate a fake lookalike URL.`);
    suggestions.push('Check the exact root domain carefully because scammers often imitate trusted brands with tiny domain changes.');
  }
  if (hasSuspiciousDomainPattern(hostname) && !isTrustedRoot) {
    score += 12;
    issues.push('The domain name itself matches phishing-style regex patterns such as login, verify, support, or secure wording.');
  }
  if (/(secure|safe|official|trusted).*(login|verify|update)/i.test(lowered)) {
    score += 10;
    issues.push('The URL uses trust-building wording alongside credential prompts.');
  }
  if (/(login|signin|account|verify).*(free|gift|bonus|update)/i.test(lowered)) {
    score += 18;
    issues.push('The URL mixes login language with urgent or promotional wording.');
  }
  if (/free|gift|bonus|win|reward/.test(lowered) && /bank|wallet|account|kyc|verify|login/.test(lowered)) {
    score += 12;
    issues.push('The link mixes financial or login requests with promotional bait.');
  }
  if (hasAny(lowered, /(verify now|claim now|act now|unlock now|review now|confirm now|respond now)/)) {
    score += 18;
    issues.push('The URL uses action-now bait that often appears in phishing campaigns.');
  }
  if (hasAny(lowered, /(support|helpdesk|customer-care|secure-update|account-recovery|auth|wallet-help|refund-center)/) && !isTrustedRoot) {
    score += 14;
    issues.push('The domain uses support or recovery wording inside an unverified hostname, which is common in phishing sites.');
  }
  if (hasAny(lowered, /(account blocked|account suspended|wallet blocked|kyc expired|payment failed|security alert|unusual sign-in|confirm identity)/)) {
    score += 20;
    issues.push('The URL includes panic-inducing account or security wording often used to push victims into acting fast.');
  }
  if (hasAny(lowered, /(you won|winner|congratulations|lottery|jackpot|claim reward|gift card)/)) {
    score += 20;
    issues.push('The URL includes reward bait that is commonly used to lure victims into scam pages.');
  }
  if (hasAny(lowered, /(login|verify|signin|account)/) && hasAny(lowered, /(account blocked|security alert|you won|claim now|gift|reward|lottery|urgent)/)) {
    score += 20;
    issues.push('The link mixes login or account prompts with reward bait or panic language, which is a high-risk phishing pattern.');
  }
  if (pathname.includes('reset') && hasAny(lowered, /(password|otp|verify|urgent|alert)/)) {
    score += 14;
    issues.push('The page path imitates an account recovery flow with urgency wording.');
  }
  if (hasAny(lowered, /(download|invoice|document|attachment|receipt)/) && hasAny(lowered, /(login|verify|secure|bank|wallet|account)/)) {
    score += 14;
    issues.push('The URL mixes document or invoice bait with account-related prompts, which is often used in phishing lures.');
  }
  if (hasAny(lowered, /(apk|download app|screen share|remote support|anydesk|teamviewer|quicksupport|telegram|whatsapp)/)) {
    score += 20;
    issues.push('The URL references app-install or remote-support wording that often appears in fraud campaigns.');
  }
  if (hasAny(lowered, /(parcel|delivery|courier|customs|shipment|track package)/) && hasAny(lowered, /(pay|verify|update|claim|login)/)) {
    score += 18;
    issues.push('The URL mixes parcel or delivery bait with payment or verification prompts, which is common in phishing lures.');
  }
  if (hasAny(lowered, /(investment|double money|profit plan|earn daily|part time|job task|recharge task)/)) {
    score += 20;
    issues.push('The URL uses investment or task-earning language often seen in fake profit and job scams.');
  }
  const websiteCombo = applyComboEscalation(score, issues, suggestions, [
    /\b(login|signin|verify|account|password|otp|wallet|payment)\b/.test(`${pathname} ${search}`) ? 'Credential Prompt' : '',
    (!isTrustedRoot && (brandInSubdomain || hostname.startsWith('www-') || hostname.includes('--') || /xn--/.test(hostname) || /@/.test(input))) ? 'Deceptive Host Pattern' : '',
    hasAny(lowered, /(account blocked|account suspended|wallet blocked|kyc expired|payment failed|security alert|unusual sign-in|confirm identity|urgent|verify now|claim now)/) ? 'Urgency Or Panic' : '',
    hasAny(lowered, /(you won|winner|congratulations|lottery|jackpot|claim reward|gift card|bonus|reward)/) ? 'Reward Bait' : '',
    hasAny(lowered, /(bank|wallet|kyc|verify|refund|claim|payment|aadhaar|pan)/) ? 'Financial Or KYC Ask' : '',
    hasAny(lowered, /(support|helpdesk|customer-care|account-recovery|refund-center|download app|remote support|anydesk|teamviewer|telegram|whatsapp)/) ? 'Support Or Takeover Push' : '',
    (/@/.test(input) || /%40|%2f|%5c|%2e/i.test(input) || /redirect=|return=|next=|continue=|token=|session=/.test(search)) ? 'Obfuscated Route' : '',
    hasAny(lowered, /(parcel|delivery|courier|invoice|document|attachment|receipt)/) ? 'Lure Content' : ''
  ], 'website');
  score = websiteCombo.score;
  if (!isTrustedRoot && score < 35) {
    score += 35;
    issues.push('This domain was not verified against a live reputation or allowlist source, so it cannot be treated as fully trusted.');
    suggestions.push('Treat unknown domains carefully until a live reputation service or manual brand verification confirms them.');
  }
  if (!issues.length) {
    suggestions.push('No strong structural red flags were detected, but you should still verify the brand and page behavior.');
  }
  if (score >= 35) {
    suggestions.push('Open the official website manually instead of trusting links from messages or emails.');
    suggestions.push('Check whether the domain exactly matches the real brand before entering any credentials.');
  }
  if (score >= 70) {
    suggestions.push('Avoid logging in, downloading files, or making payments on this page until it is independently verified.');
  }

  score = Math.min(100, score);
  return {
    feature: 'scan',
    featureLabel: 'Website Scan',
    type: 'website',
    target: input,
    hostname,
    summary: hostname,
    score,
    status: getStatus(score),
    confidence: isTrustedRoot ? 'Higher structural confidence' : 'Limited confidence without live reputation',
    comboSignals: websiteCombo.comboSignals,
    issues,
    suggestions,
    createdAt: new Date().toISOString()
  };
}

function analyzePayment(upiId, message) {
  const cleanUpi = String(upiId || '').trim();
  const cleanMessage = String(message || '').trim();
  if (!cleanUpi && !cleanMessage) return { error: 'Enter a UPI ID or payment message to analyze.' };

  let score = 0;
  const issues = [];
  const suggestions = [];
  const lowered = cleanMessage.toLowerCase();
  const senderLikeWords = ['customer care', 'support', 'bank', 'upi', 'npci', 'wallet', 'refund team', 'helpline'];
  const riskyWords = ['lottery', 'urgent', 'reward', 'refund', 'claim', 'winner', 'gift', 'cashback', 'verify', 'blocked', 'bonus', 'kyc', 'mistake', 'reverse', 'return', 'processing fee', 'task', 'job', 'investment', 'delivery', 'parcel', 'support', 'helpline', 'apk'];
  const oddHandle = cleanUpi && /@(ibl|ybl|axl|paytm|oksbi|okhdfcbank|okaxis|okicici|upi)$/i.test(cleanUpi) === false;
  const punctuationDensity = (cleanMessage.match(/[!?]/g) || []).length;
  const linkCount = (cleanMessage.match(/https?:\/\/|www\./gi) || []).length;
  const hasMoneyAmount = /(?:rs\.?|inr|₹|\$)?\s?\d{4,}/i.test(cleanMessage);

  if (cleanUpi && !/^[\w.-]{2,}@[\w.-]{2,}$/i.test(cleanUpi)) {
    score += 20;
    issues.push('The UPI ID format looks unusual or incomplete.');
  }
  if (cleanUpi && /\d{8,}|cash|prize|reward|gift|loan|refund|winner/i.test(cleanUpi)) {
    score += 16;
    issues.push('The UPI ID uses promotional or anonymous naming patterns often seen in scams.');
  }
  if (cleanUpi && oddHandle) {
    score += 10;
    issues.push('The payment handle uses an uncommon provider pattern and deserves manual verification.');
  }
  const hits = riskyWords.filter((word) => lowered.includes(word));
  if (hits.length) {
    score += Math.min(34, hits.length * 7);
    issues.push(`Suspicious payment keywords detected: ${hits.join(', ')}.`);
  }
  if (/(lottery|jackpot|winner|won|congratulations|congrats|prize money)/i.test(cleanMessage)) {
    score += 24;
    issues.push('The message uses lottery or winning-language bait, which is a classic payment scam pattern.');
  }
  if (/(claim amount|withdraw amount|release amount|collect reward|claim reward|claim your amount)/i.test(cleanMessage)) {
    score += 20;
    issues.push('The message uses reward-claim language that often appears in payment and lottery scams.');
  }
  if (/(by mistake|sent you by mistake|wrong transfer|accidental transfer|mistakenly transferred|return amount|refund back|reverse payment|return my money)/i.test(cleanMessage)) {
    score += 24;
    issues.push('The message uses accidental-transfer or reverse-payment bait, which is a common social-engineering payment scam pattern.');
  }
  if (hasMoneyAmount && /(lottery|won|winner|reward|cashback|refund|gift|prize)/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message combines a money amount with reward-style bait, which is commonly used to lure victims.');
  }
  if (hasMoneyAmount && /(by mistake|wrong transfer|reverse|return|processing fee|registration fee)/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message mixes money amounts with accidental-transfer or fee language, which is common in refund and reversal scams.');
  }
  if (/bit\.ly|tinyurl|t\.co|rebrand\.ly|pay-now|collect-request|payment-link|tiny one/i.test(cleanMessage)) {
    score += 25;
    issues.push('The message contains a shortened or suspicious payment link.');
  }
  if (/https?:\/[^/]|www\.[^\s]+|given below link|below link/i.test(cleanMessage)) {
    score += 22;
    issues.push('The message includes a direct click-link instruction or malformed link style often used in scam messages.');
  }
  if (/apk|download app|screen share|anydesk|teamviewer|quicksupport|rustdesk/i.test(cleanMessage)) {
    score += 24;
    issues.push('The message asks for app downloads or remote-access tools, which is a major scam indicator.');
  }
  if (/\b(immediately|now|asap|final warning|within 10 minutes|limited time|right away)\b/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message uses urgency pressure, which is common in scams.');
  }
  if (/upi pin|otp|cvv|card number|net banking password|mpin|share pin|share otp/i.test(cleanMessage)) {
    score += 30;
    issues.push('The message asks for secret financial credentials that legitimate support should never request.');
  }
  if (/account details|bank details|payment details|card details/i.test(cleanMessage)) {
    score += 24;
    issues.push('The message asks for account or bank details, which is a strong fraud indicator in claim and payout scams.');
  }
  if (/aadhaar|pan card|kyc document|update kyc|verify pan|reactivate wallet/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message asks for KYC or identity-document actions that are frequently abused in scams.');
  }
  if (/collect request|approve request|receive money by paying|scan to receive|send 1 rupee to verify/i.test(cleanMessage)) {
    score += 30;
    issues.push('The message may be tricking you into paying money to receive money.');
  }
  if (/kyc expired|account blocked|wallet blocked|bank account frozen|upi blocked|reactivate account/i.test(cleanMessage)) {
    score += 20;
    issues.push('The message pressures you with account-block or KYC-expiry language often used in payment scams.');
  }
  if (/call now|call this number|whatsapp|telegram|customer care number|helpline number/i.test(cleanMessage)) {
    score += 16;
    issues.push('The message pushes unofficial contact channels, which is common in scam recovery and refund fraud.');
  }
  if (/screenshot|share screen|screen recording|install app|apk file|quick support/i.test(cleanMessage)) {
    score += 20;
    issues.push('The message seeks device access or screen visibility, which can lead to account takeover.');
  }
  if (/reward credited|cashback credited|refund credited|prize approved/i.test(cleanMessage) && /click|verify|pay|approve/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message combines money-credited bait with a follow-up action request.');
  }
  if (/processing fee|registration fee|unlock fee|small fee|service charge|verification amount|token amount/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message asks for a fee before releasing money, which is a common fraud pattern.');
  }
  if (/task|part time|work from home|job offer|earn daily|investment plan|double money|telegram job|recharge task/i.test(cleanMessage)) {
    score += 20;
    issues.push('The message contains task, job, or investment bait often used in payment and recruitment scams.');
  }
  if (/parcel|courier|delivery failed|shipment held|customs charge|track package/i.test(cleanMessage) && /pay|link|verify|claim/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message uses parcel or delivery bait with payment or click instructions, which is common in phishing and fee scams.');
  }
  if (/customer care|helpline|support executive|refund department|bank manager/i.test(cleanMessage) && /call|whatsapp|telegram|download|share/i.test(cleanMessage)) {
    score += 18;
    issues.push('The message imitates support staff and pushes unofficial contact or takeover actions.');
  }
  if (/guaranteed|100% sure|confirmed refund|instant prize|assured reward/i.test(cleanMessage)) {
    score += 14;
    issues.push('The message uses guarantee-style claims that are common in fraud bait.');
  }
  if (senderLikeWords.some((word) => lowered.includes(word)) && /urgent|blocked|suspended|verify|kyc/.test(lowered)) {
    score += 15;
    issues.push('The sender language imitates support or bank teams while creating panic.');
  }
  if (/\+\d{10,}|[A-Z]{6}\d{4}/.test(cleanMessage) && !cleanUpi) {
    score += 10;
    issues.push('The sender pattern looks unfamiliar and lacks clear payment identity.');
  }
  if (/http:\/\//i.test(cleanMessage)) {
    score += 12;
    issues.push('The payment message includes a non-secure link.');
  }
  if (/dear customer|hello user|dear user|valued customer/i.test(lowered)) {
    score += 10;
    issues.push('The message uses generic greetings instead of a verified sender identity.');
  }
  if (linkCount >= 2) {
    score += 10;
    issues.push('The message includes multiple links, which increases the risk of phishing or redirection abuse.');
  }
  if (punctuationDensity >= 3) {
    score += 6;
    issues.push('The wording uses excessive alert punctuation, which often appears in scam messages.');
  }
  if (!cleanUpi && !/bank|merchant|order|invoice|upi|payment|refund/i.test(lowered)) {
    score += 8;
    issues.push('The message provides weak sender or transaction context.');
  }
  if (/(lottery|won|claim|reward|gift|prize)/i.test(cleanMessage) && /(link|account details|bank details|verify|click)/i.test(cleanMessage)) {
    score += 20;
    issues.push('The message combines reward bait with a click or details-sharing request, which is a high-risk fraud pattern.');
  }
  const paymentCombo = applyComboEscalation(score, issues, suggestions, [
    /(lottery|jackpot|winner|won|congratulations|prize|reward|gift|cashback)/i.test(cleanMessage) ? 'Prize Bait' : '',
    /(by mistake|wrong transfer|accidental transfer|return amount|refund back|reverse payment)/i.test(cleanMessage) ? 'Reversal Scam' : '',
    /account details|bank details|payment details|card details/i.test(cleanMessage) ? 'Payout Details Request' : '',
    /upi pin|otp|cvv|card number|net banking password|mpin|share pin|share otp/i.test(cleanMessage) ? 'Credential Request' : '',
    /https?:\/[^/]|https?:\/\/|www\.[^\s]+|given below link|below link|bit\.ly|tinyurl|payment-link/i.test(cleanMessage) ? 'Direct Link Push' : '',
    /\b(immediately|now|asap|final warning|within 10 minutes|limited time|right away)\b/i.test(cleanMessage) ? 'Urgency Pressure' : '',
    /aadhaar|pan card|kyc document|update kyc|verify pan|reactivate wallet/i.test(cleanMessage) ? 'KYC Request' : '',
    /apk|download app|screen share|anydesk|teamviewer|quicksupport|rustdesk|screenshot|share screen/i.test(cleanMessage) ? 'Device Takeover Push' : '',
    /customer care|helpline|support executive|refund department|bank manager|call now|whatsapp|telegram/i.test(cleanMessage) ? 'Support Impersonation' : '',
    (hasMoneyAmount && /(lottery|won|winner|reward|cashback|refund|gift|prize|processing fee|registration fee)/i.test(cleanMessage)) ? 'Money Hook' : ''
  ], 'payment');
  score = paymentCombo.score;

  if (issues.length) {
    suggestions.push('Do not click links or approve collect requests without verifying the sender from an official channel.');
    suggestions.push('Never share OTPs, UPI PINs, or remote access permissions.');
    suggestions.push('If the message claims money is waiting for you, open your official UPI app directly and verify there.');
  } else {
    suggestions.push('No strong scam signals were detected, but still verify the sender before paying or approving anything.');
  }

  score = Math.min(100, score);
  return {
    feature: 'payment',
    featureLabel: 'Payment Identification',
    type: 'payment',
    target: cleanUpi || 'Payment message only',
    summary: cleanUpi || cleanMessage.slice(0, 60) || 'Payment message only',
    score,
    status: getStatus(score),
    comboSignals: paymentCombo.comboSignals,
    issues,
    suggestions,
    createdAt: new Date().toISOString()
  };
}

function analyzePassword(password) {
  const cleanPassword = String(password || '').trim();
  if (!cleanPassword) return { error: 'Enter a password to test its security.' };

  let strength = 0;
  const issues = [];
  const suggestions = [];
  const uniqueChars = new Set(cleanPassword).size;
  const commonTokens = /(1234|password|passw0rd|p@ssw0rd|qwerty|admin|abc|welcome|welcome@123|india|letmein|iloveyou|dragon|monkey|football|pass@123|admin@123)/i;
  const normalizedLetters = cleanPassword
    .toLowerCase()
    .replace(/[@4]/g, 'a')
    .replace(/[3]/g, 'e')
    .replace(/[1!]/g, 'i')
    .replace(/[0]/g, 'o')
    .replace(/[$5]/g, 's');

  if (cleanPassword.length >= 18) strength += 40;
  else if (cleanPassword.length >= 14) strength += 32;
  else if (cleanPassword.length >= 10) strength += 20;
  else issues.push('Password is shorter than 10 characters.');

  if (/[A-Z]/.test(cleanPassword)) strength += 10; else issues.push('Add at least one uppercase letter.');
  if (/[a-z]/.test(cleanPassword)) strength += 10; else issues.push('Add lowercase letters.');
  if (/\d/.test(cleanPassword)) strength += 10; else issues.push('Include numbers.');
  if (/[^A-Za-z0-9]/.test(cleanPassword)) strength += 10; else issues.push('Include symbols for stronger protection.');
  if (uniqueChars >= Math.max(8, Math.floor(cleanPassword.length * 0.65))) strength += 12; else issues.push('The password repeats too many characters or patterns.');

  if (commonTokens.test(cleanPassword)) {
    strength -= 24;
    issues.push('Password contains a common predictable or frequently breached pattern.');
  }
  if (/(password|welcome|admin|qwerty)/.test(normalizedLetters)) {
    strength -= 20;
    issues.push('Password hides a very common word behind number or symbol substitutions.');
  }
  if (/(.)\1{2,}/.test(cleanPassword)) {
    strength -= 12;
    issues.push('Password contains repeated characters in sequence.');
  }
  if (/(\w{2,5})\1{1,}/i.test(cleanPassword)) {
    strength -= 18;
    issues.push('Password repeats the same chunk or word pattern multiple times.');
  }
  if (/0123|1234|2345|abcd|bcde|qwer|asdf|zxcv/i.test(cleanPassword)) {
    strength -= 16;
    issues.push('Password contains easy keyboard or alphabetical sequences.');
  }
  if (/^[A-Za-z]+$/.test(cleanPassword) || /^\d+$/.test(cleanPassword)) {
    strength -= 18;
    issues.push('Password uses only one character type, making it easier to guess.');
  }
  if (/19\d{2}|20\d{2}|\b\d{6,8}\b/.test(cleanPassword)) {
    strength -= 14;
    issues.push('Password appears to include a date or long numeric pattern that attackers often guess.');
  }
  if (/^[A-Z][a-z]+\d+$/.test(cleanPassword)) {
    strength -= 10;
    issues.push('Password follows a very common Name+Number style pattern.');
  }
  if (/(jan|january|feb|march|april|may|june|july|aug|september|october|november|december|india|delhi|mumbai|summer|winter)/i.test(cleanPassword)) {
    strength -= 12;
    issues.push('Password includes common calendar or location words that reduce unpredictability.');
  }
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleanPassword) || /gmail|yahoo|outlook|hotmail/i.test(cleanPassword)) {
    strength -= 18;
    issues.push('Password resembles an email or account identifier, which is risky and easier to guess.');
  }
  if (/\b\d{10}\b/.test(cleanPassword) || /98\d{8}|97\d{8}|96\d{8}/.test(cleanPassword)) {
    strength -= 16;
    issues.push('Password appears to contain a phone-number style pattern that attackers often guess.');
  }
  if (/admin|root|test|guest|user|welcome/i.test(cleanPassword) && /\d{2,4}/.test(cleanPassword)) {
    strength -= 16;
    issues.push('Password uses a role or welcome-style word combined with digits, which is a very common weak pattern.');
  }

  strength = Math.max(0, Math.min(100, strength));
  const passwordComboSignals = [
    commonTokens.test(cleanPassword) || /(password|welcome|admin|qwerty)/.test(normalizedLetters) ? 'Common Breached Pattern' : '',
    /(\w{2,5})\1{1,}/i.test(cleanPassword) || /(.)\1{2,}/.test(cleanPassword) ? 'Repeated Structure' : '',
    /0123|1234|2345|abcd|bcde|qwer|asdf|zxcv/i.test(cleanPassword) ? 'Sequence Pattern' : '',
    /^[A-Za-z]+$/.test(cleanPassword) || /^\d+$/.test(cleanPassword) ? 'Single Character Type' : '',
    /19\d{2}|20\d{2}|\b\d{6,8}\b/.test(cleanPassword) || /\b\d{10}\b/.test(cleanPassword) ? 'Date Or Number Pattern' : '',
    /gmail|yahoo|outlook|hotmail/i.test(cleanPassword) || /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleanPassword) ? 'Identifier Reuse' : ''
  ].filter(Boolean);
  if (passwordComboSignals.length >= 3) {
    strength = Math.max(0, strength - 18);
    issues.push('Several weak password patterns appear together, which makes the password easier to guess or crack.');
  }
  const riskScore = 100 - strength;
  if (strength < 70) suggestions.push('Use a longer passphrase with mixed cases, numbers, and symbols.');
  if (strength < 45) suggestions.push('Avoid common words, dates, names, and repeated keyboard patterns.');
  if (strength < 60) suggestions.push('Use a password manager to create a unique password for every account.');

  return {
    feature: 'passwordTest',
    featureLabel: 'Password Security Test',
    type: 'password-test',
    target: 'User password strength test',
    summary: `Risk check for ${cleanPassword.length}-character password`,
    score: riskScore,
    strength,
    status: getStatus(riskScore),
    comboSignals: passwordComboSignals,
    issues,
    suggestions: suggestions.length ? suggestions : ['Your password looks strong, but never reuse it across websites.'],
    createdAt: new Date().toISOString()
  };
}

function analyzeEmail(sender, subject, body) {
  const cleanSender = String(sender || '').trim();
  const cleanSubject = String(subject || '').trim();
  const cleanBody = String(body || '').trim();
  if (!cleanSender && !cleanSubject && !cleanBody) return { error: 'Enter email details to detect possible fraud.' };

  let score = 0;
  const issues = [];
  const suggestions = [];
  const combined = `${cleanSender} ${cleanSubject} ${cleanBody}`.toLowerCase();
  const senderLower = cleanSender.toLowerCase();
  const senderDomain = cleanSender.includes('@') ? cleanSender.split('@').pop().toLowerCase() : '';
  const bodyLinks = cleanBody.match(/https?:\/\/[^\s]+/gi) || [];
  const suspiciousPhrases = ['urgent', 'verify', 'suspended', 'reward', 'winner', 'payment failed', 'reset now', 'act now', 'limited time', 'security alert'];
  const punctuationDensity = (cleanBody.match(/[!?]/g) || []).length;
  const businessPhishPattern = /(invoice|billing|statement|payment|pay now|late fees|overdue|outstanding amount|secure payment link|attached pdf|attached file|review attached|prompt attention|immediate attention required)/i;
  const spoofedBillingBrandPattern = /(quickbooks|quick-books|paypal|stripe|xero|zoho|intuit|microsoft|adobe|docusign|hdfc|icici|sbi|axis|kotak|pnb|yesbank|idfc)/i;
  const phishingPatternHits = [
    /credential|password|otp|verify identity|share details/i.test(combined) ? 'credential ask' : '',
    /invoice|billing|overdue|attached pdf|payment link/i.test(combined) ? 'invoice lure' : '',
    /urgent|act now|limited time|security alert|account locked/i.test(combined) ? 'urgency pressure' : '',
    /click here|bit\.ly|tinyurl|login now|below link/i.test(combined) ? 'link push' : '',
    /bank details|account details|payment details|withdraw amount/i.test(combined) ? 'financial details request' : ''
  ].filter(Boolean);

  if (suspiciousPhrases.some((phrase) => combined.includes(phrase))) {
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
  if (/parcel|delivery|courier|shipment|customs charge|track package/i.test(combined) && /click|pay|verify|review/i.test(combined)) {
    score += 18;
    issues.push('Email uses parcel or delivery bait with an action request, which is common in phishing and fee scams.');
  }
  if (cleanSender && !/@/.test(cleanSender)) {
    score += 18;
    issues.push('Sender address format looks invalid.');
  }
  if (cleanSender && /@(gmail|yahoo|outlook|hotmail)\./i.test(cleanSender) && /bank|support|security|admin|billing|accounts/i.test(senderLower)) {
    score += 22;
    issues.push('The sender uses a free email domain while pretending to be an official service.');
  }
  if (cleanSender && /(support-paypal-secure|bank-alert|verify-access|billing-secure|update-access|security-team-alert)/i.test(cleanSender)) {
    score += 22;
    issues.push('Sender name looks spoofed or misleading.');
  }
  if (spoofedBillingBrandPattern.test(cleanSender) && senderDomain && senderDomain.includes('-')) {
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
  if (/aadhaar|pan card|kyc document|update kyc|verify pan|reactivate wallet/i.test(combined)) {
    score += 18;
    issues.push('Email requests KYC or identity-document actions often abused in account and payout scams.');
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
  if (!cleanSender && /lottery|won|claim|reward|verify|account details|bank details/i.test(combined)) {
    score += 14;
    issues.push('The email content is risky and the sender identity is missing, which increases phishing suspicion.');
  }
  if (cleanSender && !/@/.test(cleanSender) && /lottery|won|claim|reward|account details|bank details/i.test(combined)) {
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
  if (/apk|download app|anydesk|teamviewer|rustdesk|screen share|quicksupport/i.test(combined)) {
    score += 24;
    issues.push('The email promotes app download or remote-access behavior often used for account takeover and fraud.');
  }
  if (!cleanSender) {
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
  if (punctuationDensity >= 3) {
    score += 6;
    issues.push('The email uses excessive alert punctuation, which often appears in phishing messages.');
  }
  if (phishingPatternHits.length >= 3) {
    score += 16;
    issues.push(`Multiple phishing-content patterns were detected together: ${phishingPatternHits.join(', ')}.`);
  }
  const emailCombo = applyComboEscalation(score, issues, suggestions, [
    /you won|lottery|jackpot|prize|gift card|cash prize|reward approved|winner|claim amount|withdraw|collect reward/i.test(combined) ? 'Prize Or Withdrawal Bait' : '',
    /bank details|account details|payment details|withdraw amount|complete withdrawal/i.test(combined) ? 'Payout Details Request' : '',
    /password|otp|bank|upi pin|cvv|card number|share credentials|verify identity/i.test(combined) ? 'Credential Request' : '',
    /https?:\/[^/\s]|https?:\/\/[^\s]+|www\.[^\s]+|below link|given below link|click here|login now|bit\.ly|tinyurl/i.test(combined) ? 'Direct Link Push' : '',
    /account blocked|account locked|mailbox disabled|payment declined|suspended account|verify identity|urgent|security alert|reset now|act now/i.test(combined) ? 'Urgency Or Account Panic' : '',
    (!cleanSender || !/@/.test(cleanSender) || (senderDomain && (/xn--/.test(senderDomain) || (senderDomain.match(/-/g) || []).length >= 2)) || /@(gmail|yahoo|outlook|hotmail)\./i.test(cleanSender)) ? 'Sender Trust Failure' : '',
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

  return {
    feature: 'emailFraud',
    featureLabel: 'Email Fraud Detection',
    type: 'email-fraud',
    target: cleanSender || 'Email content only',
    summary: cleanSubject || 'Email fraud inspection',
    score,
    status: getStatus(score),
    comboSignals: emailCombo.comboSignals,
    issues,
    suggestions,
    createdAt: new Date().toISOString()
  };
}

function analyzeOtp(message) {
  const cleanMessage = String(message || '').trim();
  if (!cleanMessage) return { error: 'Enter the OTP message to analyze.' };

  const lowered = cleanMessage.toLowerCase();
  const issues = [];
  const suggestions = [];
  let score = 0;
  const shorteners = ['bit.ly', 'tinyurl', 't.co', 'rebrand.ly', 'goo.gl'];
  const otpKeywords = ['otp', 'code', 'verification', 'verify', 'bank', 'wallet', 'account', 'urgent', 'suspended', 'delivery', 'kyc'];
  const otpHits = otpKeywords.filter((keyword) => lowered.includes(keyword));
  const hasShortener = shorteners.some((domain) => lowered.includes(domain));
  const hasLink = /https?:\/\/|www\./i.test(cleanMessage);
  const hasUrgency = /(urgent|immediately|right away|expire|expired|final warning|limited time)/i.test(cleanMessage);
  const hasOtpShareAsk = /(share otp|send otp|reply with otp|forward otp|tell us the otp)/i.test(cleanMessage);
  const hasForcedAction = /(click here|tap here|open link|verify now|confirm now|unlock now)/i.test(cleanMessage);
  const hasAccountPressure = /(account blocked|wallet blocked|upi blocked|kyc expired|delivery failed|payment failed)/i.test(cleanMessage);
  const hasSensitiveAsk = /(upi pin|cvv|card number|password|mpin)/i.test(cleanMessage);

  if (otpHits.length) {
    score += Math.min(28, otpHits.length * 5);
    issues.push(`OTP fraud keywords detected: ${otpHits.join(', ')}.`);
  }
  if (hasShortener) {
    score += 24;
    issues.push('The OTP message contains a shortened URL that hides the final destination.');
  }
  if (hasLink) {
    score += 14;
    issues.push('The OTP message includes a clickable link, which is unusual for legitimate OTP delivery.');
  }
  if (hasUrgency) {
    score += 16;
    issues.push('The OTP message uses urgency pressure to rush the user.');
  }
  if (hasOtpShareAsk) {
    score += 28;
    issues.push('The message asks you to share or forward the OTP, which is a strong scam indicator.');
  }
  if (hasForcedAction) {
    score += 18;
    issues.push('The message pushes immediate verification or click-through behavior during the OTP flow.');
  }
  if (hasAccountPressure) {
    score += 16;
    issues.push('The message uses account, wallet, delivery, or KYC pressure wording often abused in OTP scams.');
  }
  if (hasSensitiveAsk) {
    score += 24;
    issues.push('The OTP message also asks for sensitive credentials that legitimate services should not request together.');
  }

  const otpCombo = applyComboEscalation(score, issues, suggestions, [
    hasShortener || hasLink ? 'Link Push' : '',
    hasUrgency ? 'Urgency Pressure' : '',
    hasOtpShareAsk ? 'OTP Sharing Request' : '',
    hasForcedAction ? 'Forced Verification' : '',
    hasAccountPressure ? 'Account Pressure' : '',
    hasSensitiveAsk ? 'Sensitive Credential Ask' : ''
  ], 'OTP');
  score = Math.min(100, otpCombo.score);

  if (score >= 35) {
    suggestions.push('Do not share the OTP with anyone, even if the message claims to be from support or your bank.');
    suggestions.push('Ignore message links and open the official app or website manually if you need to verify account activity.');
  } else {
    suggestions.push('Only trust OTPs you requested yourself, and ignore unexpected messages.');
  }

  return {
    feature: 'otpDetection',
    featureLabel: 'Fake OTP Detection',
    type: 'otp-detection',
    target: 'OTP message',
    summary: cleanMessage.slice(0, 80),
    score,
    status: getStatus(score),
    comboSignals: otpCombo.comboSignals,
    scamCategory: score >= 35 ? 'Suspicious OTP Scam' : 'Likely Genuine OTP',
    warningMessage: score >= 35 ? 'Warning: this message matches common fake OTP and account-takeover scam patterns.' : '',
    issues,
    suggestions,
    createdAt: new Date().toISOString()
  };
}

module.exports = {
  getStatus,
  analyzeWebsite,
  analyzePayment,
  analyzePassword,
  analyzeEmail,
  analyzeOtp
};
