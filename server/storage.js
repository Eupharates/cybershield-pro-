const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'store.json');

const defaultState = {
  users: [],
  searches: [],
  complaints: [],
  feedback: [],
  loginEvents: [],
  activityLog: [],
  passwordResets: []
};

function ensureStore() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify(defaultState, null, 2), 'utf8');
  }
}

function normalize(saved) {
  return {
    ...defaultState,
    ...(saved || {}),
    users: Array.isArray(saved?.users) ? saved.users : [],
    searches: Array.isArray(saved?.searches) ? saved.searches : [],
    complaints: Array.isArray(saved?.complaints) ? saved.complaints : [],
    feedback: Array.isArray(saved?.feedback) ? saved.feedback : [],
    loginEvents: Array.isArray(saved?.loginEvents) ? saved.loginEvents : [],
    activityLog: Array.isArray(saved?.activityLog) ? saved.activityLog : [],
    passwordResets: Array.isArray(saved?.passwordResets) ? saved.passwordResets : []
  };
}

function readStore() {
  ensureStore();
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    return normalize(JSON.parse(raw));
  } catch (error) {
    return normalize();
  }
}

function writeStore(state) {
  ensureStore();
  fs.writeFileSync(DATA_FILE, JSON.stringify(normalize(state), null, 2), 'utf8');
}

module.exports = {
  readStore,
  writeStore
};
