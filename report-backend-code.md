# Backend Code for Report

Use font size 14 when pasting this into your project report.

## File: `server/server.js` (lines 1-419)

```js
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const path = require('path');
const { getDb } = require('./db');
const {
  analyzeWebsite,
  analyzePayment,
  analyzePassword,
  analyzeEmail,
  analyzeOtp
} = require('./analysis');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const FRONTEND_ROOT = path.resolve(__dirname, '..');
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || 'admin@cyber.com').trim().toLowerCase();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || 'Admin@123');
const JWT_SECRET = String(process.env.JWT_SECRET || 'change-this-jwt-secret').trim();
const USER_JWT_EXPIRES_IN = String(process.env.USER_JWT_EXPIRES_IN || '7d').trim();
const ADMIN_JWT_EXPIRES_IN = String(process.env.ADMIN_JWT_EXPIRES_IN || '8h').trim();

app.use(cors());
app.use(express.json());
app.use(express.static(FRONTEND_ROOT));

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function normalizeOptionalEmail(value, fallback) {
  const clean = normalizeEmail(value);
  return clean || normalizeEmail(fallback) || 'guest@local';
}

function createPasswordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password || ''), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  const value = String(storedHash || '');
  if (!value.includes(':')) return password === storedHash;
  const [salt, originalHash] = value.split(':');
  const computed = crypto.scryptSync(String(password || ''), salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(originalHash, 'hex'), Buffer.from(computed, 'hex'));
}

function signToken(payload, expiresIn) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn });
}

function sanitizeUser(user) {
  if (!user) return null;
  return {
    name: user.name,
    email: user.email,
    createdAt: user.createdAt instanceof Date ? user.createdAt.toISOString() : user.createdAt,
    resetMethod: 'In-site password reset'
  };
}

function getBearerToken(req) {
  const header = String(req.headers.authorization || '').trim();
  if (!header.toLowerCase().startsWith('bearer ')) return '';
  return header.slice(7).trim();
}

function optionalAuth(req, res, next) {
  const token = getBearerToken(req);
  if (!token) return next();
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
  } catch (error) {
    req.auth = null;
  }
  next();
}

function requireAuth(role) {
  return (req, res, next) => {
    const token = getBearerToken(req);
    if (!token) {
      return res.status(401).json({ ok: false, message: 'Authorization token is required.' });
    }
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      if (role && decoded.role !== role) {
        return res.status(403).json({ ok: false, message: 'You are not allowed to access this resource.' });
      }
      req.auth = decoded;
      return next();
    } catch (error) {
      return res.status(401).json({ ok: false, message: 'Authorization token is invalid or expired.' });
    }
  };
}

function createMailer() {
  const host = String(process.env.SMTP_HOST || '').trim();
  const user = String(process.env.SMTP_USER || '').trim();
  const pass = String(process.env.SMTP_PASS || '').trim();
  const allowSelfSigned = String(process.env.SMTP_ALLOW_SELF_SIGNED || 'false').trim().toLowerCase() === 'true';
  const looksPlaceholder = !host || !user || !pass
    || user === 'your-email@example.com'
    || pass === 'your-app-password';
  if (looksPlaceholder) return null;
  return nodemailer.createTransport({
    host,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || 'false') === 'true',
    auth: { user, pass },
    tls: {
      rejectUnauthorized: !allowSelfSigned
    }
  });
}

async function logActivity(type, detail, userEmail, meta) {
  const db = await getDb();
  await db.collection('activityLog').insertOne({
    type,
    detail,
    userEmail: normalizeOptionalEmail(userEmail, 'system@local'),
    meta: meta || {},
    createdAt: new Date()
  });
}

async function recordLogin(email, mode) {
  const db = await getDb();
  await db.collection('loginEvents').insertOne({
    email,
    mode,
    createdAt: new Date()
  });
}

function toIsoCollection(items) {
  return items.map((entry) => ({
    ...entry,
    createdAt: entry.createdAt instanceof Date ? entry.createdAt.toISOString() : entry.createdAt,
    expiresAt: entry.expiresAt instanceof Date ? entry.expiresAt.toISOString() : entry.expiresAt
  }));
}

async function saveScanResult(result, userEmail) {
  const db = await getDb();
  const payload = {
    ...result,
    userEmail: normalizeOptionalEmail(userEmail),
    createdAt: result.createdAt ? new Date(result.createdAt) : new Date()
  };
  await db.collection('scans').insertOne(payload);
  await logActivity('search', `${result.featureLabel || result.feature || 'Security scan'} executed`, payload.userEmail, {
    target: result.target,
    feature: result.feature,
    score: result.score
  });
  return {
    ...payload,
    createdAt: payload.createdAt.toISOString()
  };
}

async function buildUserData(email) {
  const db = await getDb();
  const [user, searches, complaints, feedback] = await Promise.all([
    db.collection('users').findOne({ email }),
    db.collection('scans').find({ userEmail: email }).sort({ createdAt: -1 }).toArray(),
    db.collection('complaints').find({ userEmail: email }).sort({ createdAt: -1 }).toArray(),
    db.collection('feedback').find({ userEmail: email }).sort({ createdAt: -1 }).toArray()
  ]);

  return {
    user: sanitizeUser(user),
    searches: toIsoCollection(searches),
    complaints: toIsoCollection(complaints),
    feedback: toIsoCollection(feedback)
  };
}

app.get('/api/health', async (req, res) => {
  try {
    await getDb();
    return res.json({
      ok: true,
      service: 'CyberShield API',
      database: 'connected',
      mailConfigured: Boolean(createMailer())
    });
  } catch (error) {
    return res.status(500).json({
      ok: false,
      service: 'CyberShield API',
      database: 'disconnected',
      message: error.message
    });
  }
});

app.get('/', (req, res) => {
  return res.sendFile(path.join(FRONTEND_ROOT, 'index.html'));
});

app.post('/api/admin/login', async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '').trim();
  if (email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) {
    return res.status(403).json({ ok: false, message: 'Invalid admin credentials.' });
  }

  const token = signToken({
    role: 'admin',
    email,
    name: 'CyberShield Admin'
  }, ADMIN_JWT_EXPIRES_IN);

  await logActivity('admin-login', `${email} opened the admin dashboard`, email, {});
  return res.json({ ok: true, message: 'Admin access granted.', token });
});

app.post('/api/admin/logout', requireAuth('admin'), async (req, res) => {
  await logActivity('admin-logout', `${req.auth.email} closed the admin session`, req.auth.email, {});
  return res.json({ ok: true, message: 'Admin session closed.' });
});

app.post('/api/auth/signup', async (req, res) => {
  const cleanName = String(req.body?.name || '').trim();
  const cleanEmail = normalizeEmail(req.body?.email);
  const cleanPassword = String(req.body?.password || '').trim();

  if (!cleanName || !cleanEmail || !cleanPassword) {
    return res.status(400).json({ ok: false, message: 'Please fill all signup fields.' });
  }

  const db = await getDb();
  const existingUser = await db.collection('users').findOne({ email: cleanEmail });
  if (existingUser) {
    return res.status(409).json({ ok: false, message: 'That email is already registered. Please login instead.' });
  }

  const user = {
    name: cleanName,
    email: cleanEmail,
    passwordHash: createPasswordHash(cleanPassword),
    createdAt: new Date()
  };

  await db.collection('users').insertOne(user);
  await recordLogin(cleanEmail, 'signup');
  await logActivity('login', `${cleanEmail} created an account`, cleanEmail, {});

  const token = signToken({
    role: 'user',
    email: cleanEmail,
    name: cleanName
  }, USER_JWT_EXPIRES_IN);

  return res.json({
    ok: true,
    message: `Account created for ${cleanName}.`,
    token,
    user: sanitizeUser(user)
  });
});

app.post('/api/auth/login', async (req, res) => {
  const cleanEmail = normalizeEmail(req.body?.email);
  const cleanPassword = String(req.body?.password || '').trim();
  if (!cleanEmail || !cleanPassword) {
    return res.status(400).json({ ok: false, message: 'Email and password are required.' });
  }

  const db = await getDb();
  const user = await db.collection('users').findOne({ email: cleanEmail });
  if (!user || !verifyPassword(cleanPassword, user.passwordHash)) {
    return res.status(401).json({ ok: false, message: 'Login failed. Check your email and password.' });
  }

  await recordLogin(cleanEmail, 'login');
  await logActivity('login', `${cleanEmail} logged in`, cleanEmail, {});

  const token = signToken({
    role: 'user',
    email: user.email,
    name: user.name
  }, USER_JWT_EXPIRES_IN);

  return res.json({
    ok: true,
    message: `Welcome back, ${user.name}.`,
    token,
    user: sanitizeUser(user)
  });
});

app.post('/api/auth/request-reset', async (req, res) => {
  const cleanEmail = normalizeEmail(req.body?.email);
  if (!cleanEmail) {
    return res.status(400).json({ ok: false, message: 'Email is required.' });
  }

  const db = await getDb();
  const user = await db.collection('users').findOne({ email: cleanEmail });
  if (!user) {
    return res.status(404).json({ ok: false, message: 'No account was found for that email.' });
  }
  const resetCode = String(Math.floor(100000 + Math.random() * 900000));
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
  await db.collection('passwordResets').deleteMany({ email: cleanEmail });
  await db.collection('passwordResets').insertOne({
    email: cleanEmail,
    resetCode,
    createdAt: new Date(),
    expiresAt
  });
  await logActivity('reset-request', `Password reset requested for ${cleanEmail}`, cleanEmail, {});

  const mailer = createMailer();
  if (!mailer) {
    return res.status(500).json({
      ok: false,
      message: 'Email service is not configured. Add valid SMTP settings to send real reset emails.'
    });
  }

  try {
    await mailer.sendMail({
      from: process.env.SMTP_USER,
      to: cleanEmail,
      subject: 'CyberShield password reset verification code',
      text: `Your CyberShield password reset code is ${resetCode}. It expires in 15 minutes. Enter this code on the website to set a new password.`,
      html: `<div style="font-family:Arial,sans-serif;line-height:1.6;color:#1f1f1f"><h2>CyberShield Password Reset</h2><p>Your verification code is:</p><p style="font-size:28px;font-weight:700;letter-spacing:6px;margin:18px 0">${resetCode}</p><p>This code expires in 15 minutes. Enter it on the CyberShield website to set a new password.</p></div>`
    });
  } catch (error) {
    return res.status(502).json({
      ok: false,
      message: 'Reset email could not be sent right now.',
      detail: error.message
    });
  }

  return res.json({
    ok: true,
    message: 'A real verification code has been sent to your email. Enter that code on this page to continue.',
    expiresAt: expiresAt.toISOString()
  });
});

app.post('/api/auth/complete-reset', async (req, res) => {
  const cleanEmail = normalizeEmail(req.body?.email);
  const cleanCode = String(req.body?.resetCode || '').trim();
  const password = String(req.body?.newPassword || '').trim();
  const confirm = String(req.body?.confirmPassword || '').trim();

  if (!cleanEmail || !cleanCode || !password || !confirm) {
    return res.status(400).json({ ok: false, message: 'All reset fields are required.' });
  }
  if (password !== confirm) {
    return res.status(400).json({ ok: false, message: 'New password and confirm password do not match.' });
  }

  const db = await getDb();
  const reset = await db.collection('passwordResets').findOne({ email: cleanEmail, resetCode: cleanCode });
  if (!reset) {
    return res.status(400).json({ ok: false, message: 'That verification code is invalid for this account.' });
  }
  if (new Date(reset.expiresAt).getTime() < Date.now()) {
    return res.status(400).json({ ok: false, message: 'That verification code has expired. Request a new one.' });
  }

  const update = await db.collection('users').updateOne(
    { email: reset.email },
    { $set: { passwordHash: createPasswordHash(password) } }
  );
  if (!update.matchedCount) {
    return res.status(404).json({ ok: false, message: 'No account was found for that email.' });
  }

  await db.collection('passwordResets').deleteMany({ email: reset.email });
  await logActivity('reset-complete', `Password updated for ${reset.email}`, reset.email, {});
  return res.json({ ok: true, message: 'Password updated successfully.' });
});

app.post('/api/scan/website', optionalAuth, async (req, res) => {
  const result = analyzeWebsite(req.body?.url);
  if (result.error) return res.status(400).json({ ok: false, message: result.error });
  return res.json({ ok: true, result: await saveScanResult(result, req.auth?.email || req.body?.userEmail) });
});

app.post('/api/scan/payment', optionalAuth, async (req, res) => {
  const result = analyzePayment(req.body?.upiId, req.body?.message);
  if (result.error) return res.status(400).json({ ok: false, message: result.error });
  return res.json({ ok: true, result: await saveScanResult(result, req.auth?.email || req.body?.userEmail) });
});

app.post('/api/scan/otp', optionalAuth, async (req, res) => {
  const result = analyzeOtp(req.body?.message);
  if (result.error) return res.status(400).json({ ok: false, message: result.error });
  return res.json({ ok: true, result: await saveScanResult(result, req.auth?.email || req.body?.userEmail) });
});

app.post('/api/scan/password', optionalAuth, async (req, res) => {
  const result = analyzePassword(req.body?.password);
  if (result.error) return res.status(400).json({ ok: false, message: result.error });
  return res.json({ ok: true, result: await saveScanResult(result, req.auth?.email || req.body?.userEmail) });
});

app.post('/api/scan/email', optionalAuth, async (req, res) => {
  const result = analyzeEmail(req.body?.sender, req.body?.subject, req.body?.body);
  if (result.error) return res.status(400).json({ ok: false, message: result.error });
  return res.json({ ok: true, result: await saveScanResult(result, req.auth?.email || req.body?.userEmail) });
});
```

## File: `server/db.js` (full file)

```js
require('dotenv').config();

const { MongoClient } = require('mongodb');

const MONGODB_URI = String(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/cybershield-pro').trim();
const MONGODB_DB = String(process.env.MONGODB_DB || '').trim();

let clientPromise = null;
let indexesReady = false;

function getDatabaseName() {
  if (MONGODB_DB) return MONGODB_DB;
  try {
    const parsed = new URL(MONGODB_URI);
    return parsed.pathname.replace(/^\//, '') || 'cybershield-pro';
  } catch (error) {
    return 'cybershield-pro';
  }
}

async function ensureIndexes(db) {
  if (indexesReady) return;

  await Promise.all([
    db.collection('users').createIndex({ email: 1 }, { unique: true }),
    db.collection('scans').createIndex({ userEmail: 1, createdAt: -1 }),
    db.collection('complaints').createIndex({ userEmail: 1, createdAt: -1 }),
    db.collection('feedback').createIndex({ userEmail: 1, createdAt: -1 }),
    db.collection('loginEvents').createIndex({ email: 1, createdAt: -1 }),
    db.collection('activityLog').createIndex({ userEmail: 1, createdAt: -1 }),
    db.collection('passwordResets').createIndex({ token: 1 }, { unique: true }),
    db.collection('passwordResets').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 })
  ]);

  indexesReady = true;
}

async function getDb() {
  if (!clientPromise) {
    const client = new MongoClient(MONGODB_URI, {
      serverSelectionTimeoutMS: 5000
    });
    clientPromise = client.connect();
  }

  const client = await clientPromise;
  const db = client.db(getDatabaseName());
  await ensureIndexes(db);
  return db;
}

module.exports = {
  getDb
};
```

## File: `server/analysis.js` (lines 1-257)

```js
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
```

## File: `server/analysis.js` (lines 451-561)

```js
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

```
