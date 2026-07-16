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

app.get('/api/user/data', requireAuth('user'), async (req, res) => {
  return res.json({ ok: true, data: await buildUserData(req.auth.email) });
});

app.post('/api/user/complaints', requireAuth('user'), async (req, res) => {
  const target = String(req.body?.target || '').trim();
  const description = String(req.body?.description || '').trim();
  const email = normalizeEmail(req.body?.email || req.auth.email);
  if (!target || !description || !email) {
    return res.status(400).json({ ok: false, message: 'Please complete all complaint fields.' });
  }

  const db = await getDb();
  const payload = {
    target,
    description,
    email,
    userEmail: req.auth.email,
    createdAt: new Date()
  };
  await db.collection('complaints').insertOne(payload);
  await logActivity('complaint', `Complaint filed for ${target}`, req.auth.email, { target });

  return res.json({
    ok: true,
    message: 'Complaint submitted and linked to your account history.',
    complaint: { ...payload, createdAt: payload.createdAt.toISOString() }
  });
});

app.post('/api/user/feedback', requireAuth('user'), async (req, res) => {
  const name = String(req.body?.name || '').trim();
  const text = String(req.body?.text || '').trim();
  if (!name || !text) {
    return res.status(400).json({ ok: false, message: 'Please enter your name and support request.' });
  }

  const db = await getDb();
  const payload = {
    name,
    text,
    userEmail: req.auth.email,
    createdAt: new Date()
  };
  await db.collection('feedback').insertOne(payload);
  await logActivity('feedback', `Feedback submitted by ${name}`, req.auth.email, {});

  return res.json({
    ok: true,
    message: `Support request saved for ${name}. Our team will review it.`,
    feedback: { ...payload, createdAt: payload.createdAt.toISOString() }
  });
});

app.get('/api/admin/stats', requireAuth('admin'), async (req, res) => {
  const db = await getDb();
  const [users, searches, complaints, feedback, loginEvents, activityLog] = await Promise.all([
    db.collection('users').find({}).sort({ createdAt: -1 }).toArray(),
    db.collection('scans').find({}).sort({ createdAt: -1 }).toArray(),
    db.collection('complaints').find({}).sort({ createdAt: -1 }).toArray(),
    db.collection('feedback').find({}).sort({ createdAt: -1 }).toArray(),
    db.collection('loginEvents').find({}).sort({ createdAt: -1 }).toArray(),
    db.collection('activityLog').find({}).sort({ createdAt: -1 }).limit(200).toArray()
  ]);

  const websiteSearches = searches.filter((entry) => entry.feature === 'scan');
  const dangerousSites = websiteSearches.filter((entry) => entry.status?.label === 'Dangerous').slice(0, 10);
  const moderateSites = websiteSearches.filter((entry) => entry.status?.label === 'Suspicious').slice(0, 10);
  const safeSites = websiteSearches.filter((entry) => entry.status?.label === 'Safe').slice(0, 10);

  const searchCountByEmail = new Map();
  const complaintCountByEmail = new Map();
  const feedbackCountByEmail = new Map();
  const lastLoginByEmail = new Map();

  searches.forEach((entry) => {
    searchCountByEmail.set(entry.userEmail, (searchCountByEmail.get(entry.userEmail) || 0) + 1);
  });
  complaints.forEach((entry) => {
    complaintCountByEmail.set(entry.userEmail, (complaintCountByEmail.get(entry.userEmail) || 0) + 1);
  });
  feedback.forEach((entry) => {
    feedbackCountByEmail.set(entry.userEmail, (feedbackCountByEmail.get(entry.userEmail) || 0) + 1);
  });
  loginEvents.forEach((entry) => {
    if (!lastLoginByEmail.has(entry.email)) {
      lastLoginByEmail.set(entry.email, entry.createdAt);
    }
  });

  const accounts = users.map((user) => ({
    name: user.name,
    email: user.email,
    createdAt: user.createdAt instanceof Date ? user.createdAt.toISOString() : user.createdAt,
    resetMethod: 'In-site password reset',
    totalSearches: searchCountByEmail.get(user.email) || 0,
    totalComplaints: complaintCountByEmail.get(user.email) || 0,
    totalFeedback: feedbackCountByEmail.get(user.email) || 0,
    lastLoginAt: lastLoginByEmail.has(user.email)
      ? new Date(lastLoginByEmail.get(user.email)).toISOString()
      : null
  }));

  const websiteRiskCounts = {
    safe: websiteSearches.filter((entry) => entry.status?.label === 'Safe').length,
    suspicious: websiteSearches.filter((entry) => entry.status?.label === 'Suspicious').length,
    dangerous: websiteSearches.filter((entry) => entry.status?.label === 'Dangerous').length
  };

  const targetFrequencyMap = new Map();
  websiteSearches.forEach((entry) => {
    const key = entry.hostname || entry.target || 'unknown';
    targetFrequencyMap.set(key, (targetFrequencyMap.get(key) || 0) + 1);
  });
  const mostSearchedWebsites = Array.from(targetFrequencyMap.entries())
    .map(([target, count]) => ({ target, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  const dailyActivityMap = new Map();
  activityLog.forEach((entry) => {
    const day = new Date(entry.createdAt).toLocaleDateString('en-CA');
    dailyActivityMap.set(day, (dailyActivityMap.get(day) || 0) + 1);
  });
  const dailyActivity = Array.from(dailyActivityMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-7)
    .map(([day, count]) => ({ day, count }));

  const timelineMap = new Map();
  activityLog.forEach((entry) => {
    const day = new Date(entry.createdAt).toLocaleDateString('en-CA');
    const current = timelineMap.get(day) || { day, logins: 0, searches: 0, complaints: 0, feedback: 0 };
    if (entry.type === 'login' || entry.type === 'admin-login') current.logins += 1;
    if (entry.type === 'search') current.searches += 1;
    if (entry.type === 'complaint') current.complaints += 1;
    if (entry.type === 'feedback') current.feedback += 1;
    timelineMap.set(day, current);
  });
  const activityTimeline = Array.from(timelineMap.values())
    .sort((a, b) => a.day.localeCompare(b.day))
    .slice(-7);

  return res.json({
    ok: true,
    stats: {
      totalUsers: users.length,
      totalSearches: searches.length,
      totalComplaints: complaints.length,
      totalLogins: loginEvents.length,
      totalFeedback: feedback.length,
      accounts,
      searches: toIsoCollection(searches),
      complaints: toIsoCollection(complaints),
      feedback: toIsoCollection(feedback),
      loginEvents: toIsoCollection(loginEvents),
      dangerousSites: toIsoCollection(dangerousSites),
      moderateSites: toIsoCollection(moderateSites),
      safeSites: toIsoCollection(safeSites),
      websiteRiskCounts,
      mostSearchedWebsites,
      dailyActivity,
      activityTimeline,
      activityLog: toIsoCollection(activityLog.slice(0, 20))
    }
  });
});

app.use((error, req, res, next) => {
  console.error(error);
  return res.status(500).json({
    ok: false,
    message: 'CyberShield encountered an unexpected server error.',
    detail: error.message
  });
});

getDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`CyberShield API listening on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error('Failed to connect to MongoDB:', error.message);
    process.exit(1);
  });
