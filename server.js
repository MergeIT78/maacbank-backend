'use strict';
require('dotenv').config();

const express = require('express');
const cors    = require('cors');
const jwt     = require('jsonwebtoken');
const bcrypt  = require('bcryptjs');
const fs      = require('fs');
const path    = require('path');

const app = express();

/* ── Config ──────────────────────────────────────────────── */
const PORT        = process.env.PORT        || 3000;
const JWT_SECRET  = process.env.JWT_SECRET  || 'maac-change-me-in-production';
const SITE_PASS   = process.env.SITE_PASSWORD  || 'maac2025';
const ADMIN_PASS  = process.env.ADMIN_PASSWORD || 'maacadmin2025';
const DATA_PATH   = process.env.DATA_PATH   || path.join(__dirname, 'data');

const allowedOrigins = (process.env.ALLOWED_ORIGIN || '*').split(',').map(s => s.trim());

/* ── Middleware ───────────────────────────────────────────── */
app.use(express.json({ limit: '10mb' })); // 10MB to allow base64 photos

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

/* ── Helpers ─────────────────────────────────────────────── */

// Password check – supports bcrypt hashes and plaintext
async function checkPass(input, stored) {
  if (!input || !stored) return false;
  if (stored.startsWith('$2b$') || stored.startsWith('$2a$')) {
    return bcrypt.compare(input, stored);
  }
  return input === stored;
}

// JSON file read/write with fallback
function readJSON(filename, fallback = null) {
  try {
    const p = path.join(DATA_PATH, filename);
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJSON(filename, data) {
  try {
    fs.mkdirSync(DATA_PATH, { recursive: true });
    fs.writeFileSync(
      path.join(DATA_PATH, filename),
      JSON.stringify(data, null, 2),
      'utf8'
    );
    return true;
  } catch (err) {
    console.error(`[writeJSON] ${filename}:`, err.message);
    return false;
  }
}

/* ── Auth middleware ─────────────────────────────────────── */
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: 'Token invalid or expired' });
  }
}

function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user?.role !== 'admin') {
      return res.status(403).json({ error: 'Admin role required' });
    }
    next();
  });
}

/* ── Dynamic password helper (file overrides env) ───────── */
function getPasswords() {
  const saved = readJSON('passwords.json', null);
  return {
    site:  saved?.site  || SITE_PASS,
    admin: saved?.admin || ADMIN_PASS
  };
}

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

/* ═══════════════════════════════════════════════════════════
   ROUTES
═══════════════════════════════════════════════════════════ */

/* ── Health ──────────────────────────────────────────────── */
app.get('/', (_, res) => res.json({ service: 'MAAC CRM', status: 'ok', ts: Date.now() }));
app.get('/api/health', (_, res) => res.json({ ok: true, ts: Date.now() }));

/* ── Auth ────────────────────────────────────────────────── */

// Site login → 7-day JWT (for visitors after passing coming-soon gate)
app.post('/api/auth/login', async (req, res) => {
  const { password } = req.body || {};
  if (!password) return res.status(400).json({ error: 'Password required' });

  const ok = await checkPass(password, getPasswords().site);
  if (!ok) {
    return res.status(401).json({ error: 'Parolă incorectă' });
  }

  // Track login in stats
  const stats = readJSON('stats.json', { total: 0, pages: {}, logins: 0, lastLogin: null, lastVisit: null });
  stats.logins    = (stats.logins || 0) + 1;
  stats.lastLogin = new Date().toISOString();
  writeJSON('stats.json', stats);

  const token = jwt.sign({ role: 'user' }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ ok: true, token });
});

// Admin login → 12-hour JWT (for admin CRM panel)
app.post('/api/auth/admin-login', async (req, res) => {
  const { password } = req.body || {};
  if (!password) return res.status(400).json({ error: 'Password required' });

  const ok = await checkPass(password, getPasswords().admin);
  if (!ok) {
    return res.status(401).json({ error: 'Parolă admin incorectă' });
  }

  // Track admin login
  const stats = readJSON('stats.json', { total: 0, pages: {}, logins: 0, adminLogins: 0, lastLogin: null, lastVisit: null });
  stats.adminLogins = (stats.adminLogins || 0) + 1;
  writeJSON('stats.json', stats);

  const token = jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '12h' });
  res.json({ ok: true, token });
});

// Verify token (useful for admin panel to check if still logged in)
app.get('/api/auth/verify', requireAuth, (req, res) => {
  res.json({ ok: true, role: req.user.role, exp: req.user.exp });
});

/* ── Team ────────────────────────────────────────────────── */

// Public read – echipa.html fetches this
app.get('/api/team', (req, res) => {
  const team = readJSON('team.json', DEFAULT_TEAM);
  // Strip base64 photos from public response to save bandwidth (keep file paths)
  res.json(team);
});

// Protected write – admin panel saves team data
app.put('/api/team', requireAdmin, (req, res) => {
  const data = req.body;
  if (!data?.featured || !Array.isArray(data?.brokers)) {
    return res.status(400).json({ error: 'Format invalid: required { featured, brokers[] }' });
  }
  const saved = writeJSON('team.json', data);
  if (!saved) return res.status(500).json({ error: 'Could not save data' });
  res.json({ ok: true, updatedAt: new Date().toISOString() });
});

/* ── Stats ───────────────────────────────────────────────── */

// Track a page visit (no auth required – called from main.js on each page)
app.post('/api/stats/visit', (req, res) => {
  const { page } = req.body || {};
  if (!page) return res.status(400).json({ error: 'page required' });

  const stats = readJSON('stats.json', { total: 0, pages: {}, lastVisit: null });
  stats.total          = (stats.total  || 0) + 1;
  stats.pages          = stats.pages   || {};
  stats.pages[page]    = (stats.pages[page] || 0) + 1;
  stats.lastVisit      = new Date().toISOString();

  writeJSON('stats.json', stats);
  res.json({ ok: true });
});

// Get stats (admin only)
app.get('/api/stats', requireAdmin, (req, res) => {
  res.json(readJSON('stats.json', { total: 0, pages: {}, lastVisit: null }));
});

// Reset stats (admin only)
app.delete('/api/stats', requireAdmin, (req, res) => {
  const saved = writeJSON('stats.json', { total: 0, pages: {}, logins: 0, adminLogins: 0, lastLogin: null, lastVisit: null });
  if (!saved) return res.status(500).json({ error: 'Could not reset stats' });
  res.json({ ok: true });
});

/* ── Passwords ───────────────────────────────────────────── */

// Change site or admin password (admin only)
app.put('/api/auth/passwords', requireAdmin, async (req, res) => {
  const { type, password } = req.body || {};
  if (!type || !password) return res.status(400).json({ error: 'type and password required' });
  if (!['site', 'admin'].includes(type)) return res.status(400).json({ error: 'type must be site or admin' });
  if (password.length < 6) return res.status(400).json({ error: 'Password too short (min 6 chars)' });

  // Hash the new password
  const hashed = await bcrypt.hash(password, 10);

  // Merge with existing saved passwords
  const current = readJSON('passwords.json', {});
  current[type] = hashed;
  const saved = writeJSON('passwords.json', current);
  if (!saved) return res.status(500).json({ error: 'Could not save password' });

  // If admin password changed → current token stays valid until expiry (that's fine)
  res.json({ ok: true, message: `${type} password updated` });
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
  console.log(`Data path: ${DATA_PATH}`);
  console.log(`Allowed origins: ${allowedOrigins.join(', ')}`);
});
