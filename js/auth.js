(function () {
  const STORAGE_KEY = 'cybershield-pro-data';
  const THEME_STYLESHEET_ID = 'cybershield-theme-styles';
  const THEME_KEY = 'cybershield-theme';
  const ADMIN_EMAIL = 'admin@cyber.com';
  const ADMIN_PASSWORD = 'Admin@123';

  function getStorage() {
    return window.CSStorage || null;
  }

  const defaultState = {
    users: [],
    currentUser: null,
    userToken: null,
    searches: [],
    complaints: [],
    feedback: [],
    adminUnlocked: false,
    adminToken: null,
    pendingFeature: null,
    loginEvents: [],
    activityLog: [],
    passwordResets: [],
    theme: 'dark'
  };

  function normalizeState(saved) {
    const merged = { ...defaultState, ...(saved || {}) };
    if ((!merged.searches || !merged.searches.length) && Array.isArray(merged.scans) && merged.scans.length) {
      merged.searches = merged.scans;
    }
    if (!Array.isArray(merged.users)) merged.users = [];
    if (!Array.isArray(merged.searches)) merged.searches = [];
    if (!Array.isArray(merged.complaints)) merged.complaints = [];
    if (!Array.isArray(merged.feedback)) merged.feedback = [];
    if (!Array.isArray(merged.loginEvents)) merged.loginEvents = [];
    if (!Array.isArray(merged.activityLog)) merged.activityLog = [];
    if (!Array.isArray(merged.passwordResets)) merged.passwordResets = [];
    if (typeof merged.adminToken !== 'string' && merged.adminToken !== null) merged.adminToken = null;
    if (typeof merged.userToken !== 'string' && merged.userToken !== null) merged.userToken = null;
    merged.theme = merged.theme === 'light' ? 'light' : 'dark';
    return merged;
  }

  function loadState() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY));
      const normalized = normalizeState(saved);
      const storage = getStorage();
      if (storage && typeof storage.syncHistoryFromSearches === 'function') {
        normalized.searches = storage.syncHistoryFromSearches(normalized.searches);
      }
      return normalized;
    } catch (error) {
      return normalizeState();
    }
  }

  let state = loadState();

  function saveState() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    localStorage.setItem(THEME_KEY, state.theme);
    const storage = getStorage();
    if (storage && typeof storage.syncHistoryFromSearches === 'function') {
      storage.syncHistoryFromSearches(state.searches);
    }
  }

  function getState() {
    return state;
  }

  function refreshState() {
    state = loadState();
    return state;
  }

  function setText(id, value) {
    const node = document.getElementById(id);
    if (node) node.textContent = value;
  }

  function setHTML(id, value) {
    const node = document.getElementById(id);
    if (node) node.innerHTML = value;
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDate(value, withYear) {
    return new Date(value).toLocaleString('en-IN', withYear ? {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    } : {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  function currentEmail() {
    return state.currentUser ? state.currentUser.email : 'guest@local';
  }

  function currentName() {
    return state.currentUser ? state.currentUser.name : 'Guest';
  }

  function logActivity(type, detail, meta) {
    state.activityLog.unshift({
      type,
      detail,
      meta: meta || {},
      createdAt: new Date().toISOString(),
      userEmail: currentEmail()
    });
    state.activityLog = state.activityLog.slice(0, 150);
  }

  function setPendingFeature(target) {
    state.pendingFeature = target;
    saveState();
  }

  function consumePendingFeature() {
    const target = state.pendingFeature;
    state.pendingFeature = null;
    saveState();
    return target;
  }

  function getPendingFeature() {
    return state.pendingFeature;
  }

  function getVisibleSearches() {
    const email = currentEmail();
    return state.searches.filter((entry) => entry.userEmail === email);
  }

  function getVisibleComplaints() {
    const email = currentEmail();
    return state.complaints.filter((entry) => entry.userEmail === email);
  }

  function getVisibleFeedback() {
    const email = currentEmail();
    return state.feedback.filter((entry) => entry.userEmail === email);
  }

  function setCurrentUser(user) {
    state.currentUser = user ? { name: user.name, email: user.email } : null;
    saveState();
  }

  function setAuthSession(user, token) {
    state.currentUser = user ? { name: user.name, email: user.email } : null;
    state.userToken = token || null;
    saveState();
  }

  function clearAuthSession() {
    state.currentUser = null;
    state.userToken = null;
    saveState();
  }

  function replaceUsers(users) {
    state.users = Array.isArray(users) ? users : [];
    saveState();
  }

  function setAdminUnlocked(value) {
    state.adminUnlocked = Boolean(value);
    saveState();
  }

  function setAdminSession(token) {
    state.adminUnlocked = Boolean(token);
    state.adminToken = token || null;
    saveState();
  }

  function addSearch(entry, limit) {
    const payload = {
      ...entry,
      input: entry.input || entry.target || entry.summary || 'No input provided',
      authenticity: entry.authenticity || (entry.status && entry.status.label === 'Safe' ? 'Likely Safe' : 'Possibly Fake'),
      createdAt: entry.createdAt || new Date().toISOString(),
      userEmail: entry.userEmail || currentEmail()
    };
    state.searches = state.searches.filter((item) => !(
      item.createdAt === payload.createdAt
      && item.target === payload.target
      && item.feature === payload.feature
      && item.userEmail === payload.userEmail
    ));
    state.searches.unshift(payload);
    state.searches = state.searches.slice(0, limit || 120);
    logActivity('search', `${payload.featureLabel || payload.feature || payload.type} used`, { target: payload.target, score: payload.score || 0 });
    saveState();
    return payload;
  }

  function addComplaint(payload, limit) {
    state.complaints.unshift({
      ...payload,
      createdAt: payload.createdAt || new Date().toISOString(),
      userEmail: payload.userEmail || currentEmail()
    });
    state.complaints = state.complaints.slice(0, limit || 40);
    logActivity('complaint', `Complaint filed for ${payload.target}`, { target: payload.target });
    saveState();
  }

  function addFeedback(payload, limit) {
    state.feedback.unshift({
      ...payload,
      createdAt: payload.createdAt || new Date().toISOString(),
      userEmail: payload.userEmail || currentEmail()
    });
    state.feedback = state.feedback.slice(0, limit || 30);
    logActivity('feedback', `Feedback submitted by ${payload.name}`, {});
    saveState();
  }

  function signup(name, email, password) {
    const cleanName = String(name || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPassword = String(password || '').trim();
    if (!cleanName || !cleanEmail || !cleanPassword) {
      return { ok: false, message: 'Please fill all signup fields.' };
    }
    if (state.users.some((user) => user.email === cleanEmail)) {
      return { ok: false, message: 'That email is already registered. Please login instead.' };
    }
    state.users.push({
      name: cleanName,
      email: cleanEmail,
      password: cleanPassword,
      createdAt: new Date().toISOString()
    });
    setAuthSession({ name: cleanName, email: cleanEmail }, null);
    state.loginEvents.unshift({ email: cleanEmail, createdAt: new Date().toISOString(), mode: 'signup' });
    logActivity('login', `${cleanEmail} created an account`, {});
    saveState();
    return { ok: true, message: `Account created for ${cleanName}.`, user: state.currentUser };
  }

  function login(email, password) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPassword = String(password || '').trim();
    const match = state.users.find((user) => user.email === cleanEmail && user.password === cleanPassword);
    if (!match) {
      return { ok: false, message: 'Login failed. Check your email and password.' };
    }
    setAuthSession({ name: match.name, email: match.email }, null);
    state.loginEvents.unshift({ email: cleanEmail, createdAt: new Date().toISOString(), mode: 'login' });
    state.loginEvents = state.loginEvents.slice(0, 200);
    logActivity('login', `${cleanEmail} logged in`, {});
    saveState();
    return { ok: true, message: `Welcome back, ${match.name}.`, user: state.currentUser };
  }

  function logout() {
    logActivity('logout', `${currentEmail()} logged out`, {});
    state.currentUser = null;
    state.userToken = null;
    state.adminUnlocked = false;
    state.adminToken = null;
    saveState();
    return { ok: true, message: 'You have been logged out.' };
  }

  function requestPasswordReset(email) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail) {
      return { ok: false, message: 'Enter your registered email first.' };
    }
    const user = state.users.find((item) => item.email === cleanEmail);
    if (!user) {
      return { ok: false, message: 'No account was found for that email.' };
    }
    const resetCode = String(Math.floor(100000 + Math.random() * 900000));
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    state.passwordResets = state.passwordResets.filter((item) => item.email !== cleanEmail);
    state.passwordResets.unshift({
      email: cleanEmail,
      resetCode,
      createdAt: new Date().toISOString(),
      expiresAt
    });
    state.passwordResets = state.passwordResets.slice(0, 50);
    logActivity('reset-request', `Password reset requested for ${cleanEmail}`, {});
    saveState();
    return {
      ok: true,
      message: `A verification code has been generated for ${cleanEmail}. Use code ${resetCode} to confirm the reset on this page.`,
      expiresAt
    };
  }

  function completePasswordReset(email, resetCode, newPassword, confirmPassword) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanCode = String(resetCode || '').trim();
    const password = String(newPassword || '').trim();
    const confirm = String(confirmPassword || '').trim();
    if (!cleanEmail || !cleanCode || !password || !confirm) {
      return { ok: false, message: 'Please complete all reset fields.' };
    }
    if (password !== confirm) {
      return { ok: false, message: 'New password and confirm password do not match.' };
    }
    const reset = state.passwordResets.find((item) => item.email === cleanEmail && item.resetCode === cleanCode);
    if (!reset) {
      return { ok: false, message: 'That verification code is invalid for this account.' };
    }
    if (new Date(reset.expiresAt).getTime() < Date.now()) {
      return { ok: false, message: 'That verification code has expired. Request a new one.' };
    }
    const user = state.users.find((item) => item.email === reset.email);
    if (!user) {
      return { ok: false, message: 'No account was found for that email.' };
    }
    user.password = password;
    state.passwordResets = state.passwordResets.filter((item) => item.token !== cleanToken);
    logActivity('reset-complete', `Password updated for ${reset.email}`, {});
    saveState();
    return { ok: true, message: 'Password updated successfully. You can now login with the new password.' };
  }

  function loginAdmin(email, password) {
    if (String(email || '').trim().toLowerCase() === ADMIN_EMAIL && String(password || '').trim() === ADMIN_PASSWORD) {
      state.adminUnlocked = true;
      logActivity('admin', 'Admin unlocked dashboard', {});
      saveState();
      return { ok: true, message: 'Admin access granted.' };
    }
    state.adminUnlocked = false;
    saveState();
    return { ok: false, message: 'Invalid admin credentials.' };
  }

  function ensureThemeStylesheet() {
    if (document.getElementById(THEME_STYLESHEET_ID)) return;
    const link = document.createElement('link');
    link.id = THEME_STYLESHEET_ID;
    link.rel = 'stylesheet';
    link.href = 'css/theme.css?v=20260403a';
    document.head.appendChild(link);
  }

  function applyTheme(theme) {
    const value = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', value);
    document.body?.setAttribute('data-theme-ready', 'true');
    state.theme = value;
    saveState();
    const toggle = document.getElementById('themeToggleBtn');
    if (toggle) toggle.textContent = value === 'light' ? 'Dark Mode' : 'Light Mode';
  }

  function setTheme(theme) {
    applyTheme(theme);
  }

  function toggleTheme() {
    applyTheme(state.theme === 'light' ? 'dark' : 'light');
  }

  function placeThemeToggle(button) {
    if (!button) return;
    const logoutLink = document.querySelector('[data-auth-logout="true"], #logoutEverywhereBtn');
    const nav = logoutLink?.parentElement || document.querySelector('.nav-links');
    if (nav) {
      if (button.parentElement !== nav) button.remove();
      if (logoutLink && logoutLink.parentElement === nav) {
        logoutLink.insertAdjacentElement('afterend', button);
      } else if (button.parentElement !== nav) {
        nav.appendChild(button);
      }
      return;
    }
    if (button.parentElement !== document.body) {
      button.remove();
      document.body.appendChild(button);
    }
  }

  function mountThemeToggle() {
    if (!document.body) return;
    let button = document.getElementById('themeToggleBtn');
    if (!button) {
      button = document.createElement('button');
      button.id = 'themeToggleBtn';
      button.className = 'theme-toggle-btn';
      button.type = 'button';
      button.addEventListener('click', toggleTheme);
    }
    button.textContent = state.theme === 'light' ? 'Dark Mode' : 'Light Mode';
    placeThemeToggle(button);
  }

  function initTheme() {
    ensureThemeStylesheet();
    const storedTheme = localStorage.getItem(THEME_KEY);
    state.theme = storedTheme === 'light' ? 'light' : state.theme;
    applyTheme(state.theme);
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', mountThemeToggle, { once: true });
      return;
    }
    mountThemeToggle();
  }

  initTheme();

  window.CSAuth = {
    STORAGE_KEY,
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    getState,
    refreshState,
    saveState,
    setText,
    setHTML,
    escapeHtml,
    formatDate,
    currentEmail,
    currentName,
    setPendingFeature,
    getPendingFeature,
    consumePendingFeature,
    getVisibleSearches,
    getVisibleComplaints,
    getVisibleFeedback,
    setCurrentUser,
    setAuthSession,
    clearAuthSession,
    replaceUsers,
    setAdminUnlocked,
    setAdminSession,
    addSearch,
    addComplaint,
    addFeedback,
    signup,
    login,
    logout,
    requestPasswordReset,
    completePasswordReset,
    loginAdmin,
    logActivity,
    setTheme,
    toggleTheme,
    initTheme,
    mountThemeToggle
  };
})();
