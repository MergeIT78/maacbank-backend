'use strict';
require('dotenv').config();

const express  = require('express');
const cors     = require('cors');
const jwt      = require('jsonwebtoken');
const bcrypt   = require('bcryptjs');
const mongoose = require('mongoose');

const app = express();

/* ── Config ──────────────────────────────────────────────── */
const PORT       = process.env.PORT           || 3000;
const JWT_SECRET = process.env.JWT_SECRET     || 'maac-change-me-in-production';
const SITE_PASS  = process.env.SITE_PASSWORD  || 'maac2025';
const ADMIN_PASS = process.env.ADMIN_PASSWORD || 'maacadmin2025';
const MONGO_URI  = process.env.MONGODB_URI    || '';

const allowedOrigins = (process.env.ALLOWED_ORIGIN || '*').split(',').map(s => s.trim());

/* ── Middleware ───────────────────────────────────────────── */
app.use(express.json({ limit: '10mb' }));
app.use(cors({
  origin: (origin, cb) => {
    if (allowedOrigins.includes('*') || !origin || allowedOrigins.includes(origin)) {
      cb(null, true);
    } else {
      cb(new Error('Not allowed by CORS'));
    }
  },
  credentials: true
}));

/* ── MongoDB ─────────────────────────────────────────────── */
if (MONGO_URI) {
  mongoose.connect(MONGO_URI)
    .then(() => console.log('✓ MongoDB connected'))
    .catch(err => console.error('✗ MongoDB error:', err.message));
} else {
  console.warn('⚠  MONGODB_URI not set — set it in environment variables');
}

/* ── Models ──────────────────────────────────────────────── */

// Team – single document (upsert pattern)
const Team = mongoose.model('Team', new mongoose.Schema({
  featured: mongoose.Schema.Types.Mixed,
  brokers:  [mongoose.Schema.Types.Mixed]
}, { timestamps: true }));

// Stats – single document, atomic increments via $inc
const Stats = mongoose.model('Stats', new mongoose.Schema({
  total:       { type: Number, default: 0 },
  pages:       { type: mongoose.Schema.Types.Mixed, default: {} },
  logins:      { type: Number, default: 0 },
  adminLogins: { type: Number, default: 0 },
  lastLogin:   Date,
  lastVisit:   Date
}));

// Passwords – single document, overrides env vars at runtime
const Passwords = mongoose.model('Passwords', new mongoose.Schema({
  site:  String,
  admin: String
}));

/* ── Default team data ───────────────────────────────────── */
const DEFAULT_TEAM = {
  featured: {
    id: 'edu-dina',
    name: 'Eduard Dina',
    role: 'Director General',
    badge: 'Director General',
    title: 'Director General · MAAC Bank',
    bio1: 'Eduard Dina conduce echipa MAAC Bank cu pasiune și dedicare, aducând o viziune clară asupra consultanței financiare de calitate. Cu o expertiză solidă în piața imobiliară și bancară românească, Eduard a construit MAAC Bank ca pe un partener de încredere pentru toți cei care caută cele mai bune soluții de creditare din Sibiu și împrejurimi.',
    bio2: 'Misiunea sa: să ofere fiecărui client acces la informații clare, comparații corecte și soluții reale — fără costuri ascunse, fără presiune.',
    phone: '0722622403',
    whatsapp: '40722622403',
    photo: 'agent/Eduard_Dina.jpg'
  },
  brokers: [
    { id: 'b1', name: 'Ana Popescu',   role: 'Broker Financiar Senior', badge: 'Broker Financiar Senior', title: 'Broker Financiar Senior · MAAC Bank', photo: null },
    { id: 'b2', name: 'Mihai Ionescu', role: 'Broker Financiar',        badge: 'Broker Financiar',        title: 'Broker Financiar · MAAC Bank',        photo: null },
    { id: 'b3', name: 'Raluca Stan',   role: 'Broker Financiar',        badge: 'Broker Financiar',        title: 'Broker Financiar · MAAC Bank',        photo: null }
  ]
};

/* ── Helpers ─────────────────────────────────────────────── */
async function checkPass(input, stored) {
  if (!input || !stored) return false;
  if (stored.startsWith('$2b$') || stored.startsWith('$2a$')) {
    return bcrypt.compare(input, stored);
  }
  return input === stored;
}

async function getPasswords() {
  try {
    const saved = await Passwords.findOne();
    return {
      site:  saved?.site  || SITE_PASS,
      admin: saved?.admin || ADMIN_PASS
    };
  } catch {
    return { site: SITE_PASS, admin: ADMIN_PASS };
  }
}

/* ── Auth middleware ─────────────────────────────────────── */
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalid or expired' });
  }
}

function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin role required' });
    next();
  });
}

/* ═══════════════════════════════════════════════════════════
   ROUTES
═══════════════════════════════════════════════════════════ */

/* ── Health ──────────────────────────────────────────────── */
app.get('/', (_, res) => res.json({ service: 'MAAC CRM', status: 'ok', ts: Date.now() }));

app.get('/api/health', (_, res) => res.json({
  ok: true,
  ts: Date.now(),
  db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
}));

/* ── Auth ────────────────────────────────────────────────── */

// Site login → 7-day JWT
app.post('/api/auth/login', async (req, res) => {
  try {
    const { password } = req.body || {};
    if (!password) return res.status(400).json({ error: 'Password required' });

    const ok = await checkPass(password, (await getPasswords()).site);
    if (!ok) return res.status(401).json({ error: 'Parolă incorectă' });

    await Stats.findOneAndUpdate(
      {},
      { $inc: { logins: 1 }, $set: { lastLogin: new Date() } },
      { upsert: true }
    );

    const token = jwt.sign({ role: 'user' }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin login → 12-hour JWT
app.post('/api/auth/admin-login', async (req, res) => {
  try {
    const { password } = req.body || {};
    if (!password) return res.status(400).json({ error: 'Password required' });

    const ok = await checkPass(password, (await getPasswords()).admin);
    if (!ok) return res.status(401).json({ error: 'Parolă admin incorectă' });

    await Stats.findOneAndUpdate(
      {},
      { $inc: { adminLogins: 1 } },
      { upsert: true }
    );

    const token = jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '12h' });
    res.json({ ok: true, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Verify token
app.get('/api/auth/verify', requireAuth, (req, res) => {
  res.json({ ok: true, role: req.user.role, exp: req.user.exp });
});

// Change password (admin only)
app.put('/api/auth/passwords', requireAdmin, async (req, res) => {
  try {
    const { type, password } = req.body || {};
    if (!type || !password) return res.status(400).json({ error: 'type and password required' });
    if (!['site', 'admin'].includes(type)) return res.status(400).json({ error: 'type must be "site" or "admin"' });
    if (password.length < 6) return res.status(400).json({ error: 'Minimum 6 characters' });

    const hashed = await bcrypt.hash(password, 10);
    await Passwords.findOneAndUpdate({}, { [type]: hashed }, { upsert: true });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ── Team ────────────────────────────────────────────────── */

// Public read
app.get('/api/team', async (req, res) => {
  try {
    const team = await Team.findOne();
    if (!team) return res.json(DEFAULT_TEAM);
    res.json({ featured: team.featured, brokers: team.brokers });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Protected write (admin only)
app.put('/api/team', requireAdmin, async (req, res) => {
  try {
    const { featured, brokers } = req.body;
    if (!featured || !Array.isArray(brokers)) {
      return res.status(400).json({ error: 'Format invalid: required { featured, brokers[] }' });
    }
    await Team.findOneAndUpdate(
      {},
      { featured, brokers },
      { upsert: true, new: true }
    );
    res.json({ ok: true, updatedAt: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ── Stats ───────────────────────────────────────────────── */

// Track page visit (public)
app.post('/api/stats/visit', async (req, res) => {
  try {
    const { page } = req.body || {};
    if (!page) return res.status(400).json({ error: 'page required' });

    await Stats.findOneAndUpdate(
      {},
      {
        $inc: { total: 1, [`pages.${page}`]: 1 },
        $set: { lastVisit: new Date() }
      },
      { upsert: true }
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Get stats (admin only)
app.get('/api/stats', requireAdmin, async (req, res) => {
  try {
    const stats = await Stats.findOne();
    if (!stats) return res.json({ total: 0, pages: {}, logins: 0, adminLogins: 0, lastLogin: null, lastVisit: null });
    res.json(stats);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Reset stats (admin only)
app.delete('/api/stats', requireAdmin, async (req, res) => {
  try {
    await Stats.deleteMany({});
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ── 404 ─────────────────────────────────────────────────── */
app.use((req, res) => res.status(404).json({ error: `Route not found: ${req.method} ${req.path}` }));

/* ── Global error handler ────────────────────────────────── */
app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: err.message || 'Internal server error' });
});

/* ── Start ───────────────────────────────────────────────── */
app.listen(PORT, () => {
  console.log(`MAAC CRM running → http://localhost:${PORT}`);
  console.log(`Allowed origins: ${allowedOrigins.join(', ')}`);
});
