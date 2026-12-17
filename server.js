const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');

const SECRET = process.env.JWT_SECRET || 'change-this-secret-in-production';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@gdgcmsit.dev').toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'ChangeMe@123';

const db = new Database(path.join(__dirname, 'data.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  enrollment TEXT, phone TEXT, branch TEXT, year TEXT, domain TEXT, reason TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);

// Seed the admin account once
if (!db.prepare('SELECT id FROM users WHERE email=?').get(ADMIN_EMAIL)) {
  db.prepare("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?, 'admin')")
    .run('GDGC Admin', ADMIN_EMAIL, bcrypt.hashSync(ADMIN_PASSWORD, 12));
  console.log(`Admin created: ${ADMIN_EMAIL} (set ADMIN_EMAIL / ADMIN_PASSWORD env vars to change)`);
}

const app = express();
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const clean = (v, n = 200) => String(v ?? '').trim().slice(0, n);

function issue(res, user) {
  const token = jwt.sign({ id: user.id, role: user.role }, SECRET, { expiresIn: '7d' });
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 7 * 864e5, secure: process.env.NODE_ENV === 'production' });
}
function auth(req, _res, next) {
  try { req.user = jwt.verify(req.cookies.token, SECRET); } catch { req.user = null; }
  next();
}
const requireAdmin = (req, res, next) => {
  if (!req.user || req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access only.' });
  next();
};
app.use(auth);

const publicUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });

app.post('/api/register', (req, res) => {
  const b = req.body || {};
  const d = {
    name: clean(b.name, 80), email: clean(b.email, 120).toLowerCase(), enrollment: clean(b.enrollment, 30),
    phone: clean(b.phone, 20), branch: clean(b.branch, 60), year: clean(b.year, 20),
    domain: clean(b.domain, 60), reason: clean(b.reason, 500)
  };
  const password = String(b.password || '');
  if (!d.name || !d.enrollment || !d.branch || !d.year) return res.status(400).json({ error: 'Fill in name, enrollment number, branch and year.' });
  if (!emailOk(d.email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  if (db.prepare('SELECT id FROM users WHERE email=?').get(d.email)) return res.status(409).json({ error: 'This email is already registered. Log in instead.' });
  const info = db.prepare(`INSERT INTO users (name,email,password_hash,enrollment,phone,branch,year,domain,reason)
    VALUES (@name,@email,@hash,@enrollment,@phone,@branch,@year,@domain,@reason)`).run({ ...d, hash: bcrypt.hashSync(password, 12) });
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(info.lastInsertRowid);
  issue(res, user);
  res.json({ user: publicUser(user) });
});

function login(role) {
  return (req, res) => {
    const email = clean(req.body?.email, 120).toLowerCase();
    const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    const ok = u && u.role === role && bcrypt.compareSync(String(req.body?.password || ''), u.password_hash);
    if (!ok) return res.status(401).json({ error: 'Email or password is incorrect.' });
    issue(res, u);
    res.json({ user: publicUser(u) });
  };
}
app.post('/api/login', login('member'));
app.post('/api/admin/login', login('admin'));
app.post('/api/logout', (_req, res) => { res.clearCookie('token'); res.json({ ok: true }); });

app.get('/api/me', (req, res) => {
  if (!req.user) return res.json({ user: null });
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  res.json({ user: u ? publicUser(u) : null });
});

app.get('/api/admin/members', requireAdmin, (_req, res) => {
  const rows = db.prepare(`SELECT id,name,email,enrollment,phone,branch,year,domain,reason,created_at
    FROM users WHERE role='member' ORDER BY created_at DESC`).all();
  res.json({ members: rows });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`GDGC MSIT running at http://localhost:${port}`));
