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
