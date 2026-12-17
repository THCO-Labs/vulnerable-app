'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const { initDatabase } = require('./db');

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.disable('x-powered-by');
app.set('trust proxy', 1);

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(24).toString('hex');
const REVOKED_SESSIONS = new Set();

let db = null;

// Optional Atom Defender inline protection middleware
const defenderEnabled = Boolean(
  process.env.ATOM_SECURITY_API_BASE &&
  process.env.ATOM_SECURITY_APP_ID &&
  process.env.ATOM_SECURITY_APP_KEY
);

let protectionMiddleware = null;
if (defenderEnabled) {
  const { createProtection } = require('./atom-security-protection.cjs');
  protectionMiddleware = createProtection({
    apiBase: process.env.ATOM_SECURITY_API_BASE,
    appId: process.env.ATOM_SECURITY_APP_ID,
    apiKey: process.env.ATOM_SECURITY_APP_KEY,
    failureMode: process.env.ATOM_SECURITY_FAILURE_MODE || 'closed',
    inventoryReporting: true,
    identityResolver: (req) => {
      if (!req.session || !req.session.userId || !db) return null;
      const user = db.queryOne('SELECT id, username, role FROM users WHERE id = ?', [req.session.userId]);
      if (!user) return null;
      return {
        subject: String(user.id),
        username: user.username,
        role: user.role,
        session_id: req.sessionID,
      };
    },
    revokeSession: async (sessionId) => {
      if (sessionId) REVOKED_SESSIONS.add(String(sessionId));
      return true;
    },
    verifySessionRevoked: async (sessionId) => REVOKED_SESSIONS.has(String(sessionId)),
  });
  app.use(protectionMiddleware.ingress);
}

app.use(cookieParser());
const captureRaw = (req, _res, buf) => { req.atomRawBody = buf; };
app.use(express.json({ limit: '64kb', verify: captureRaw }));
app.use(express.urlencoded({ extended: true, limit: '64kb', verify: captureRaw }));
app.use(session({
  name: 'aurelia.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production' && process.env.COOKIE_SECURE === 'true',
    maxAge: 1000 * 60 * 60 * 24 * 7,
  },
}));

app.use((req, res, next) => {
  if (req.sessionID && REVOKED_SESSIONS.has(req.sessionID)) {
    return req.session.destroy(() => res.status(401).json({ error: 'Session revoked' }));
  }
  res.set('X-Server', 'aurelia-archive/3.2');
  return next();
});

if (protectionMiddleware) {
  app.use(protectionMiddleware);
}

app.use(express.static(path.join(__dirname, 'public')));

const exhibitions = [
  { id: 1, title: 'Lines of Knowledge: Writing Before Ink', curator: 'Ada Curator', opens: '2026-03-01', closes: '2026-08-30', rooms: ['Egyptian Antiquities', 'Ancient Near East'], blurb: 'From trilingual decree fragments to Sumerian administrative clay ledgers.', artifactIds: [1, 4, 6] },
  { id: 2, title: 'Instruments of the Heavens', curator: 'Ada Curator', opens: '2026-06-15', closes: '2027-01-10', rooms: ['Hall of Instruments', 'Greek Science'], blurb: 'Planispheric astrolabes, geared orreries, and baroque armillary spheres.', artifactIds: [2, 5, 15] },
  { id: 3, title: 'Threads of Identity', curator: 'Priya Raman', opens: '2026-09-05', closes: '2027-02-28', rooms: ['Textile Court'], blurb: 'Silk star charts, Andean camelid tunics, and late-antique linen.', artifactIds: [6, 11, 16] },
];

const events = [
  { id: 1, title: "Curator's Tour: Lines of Knowledge", date: '2026-12-19', time: '18:30', place: 'Egyptian Antiquities' },
  { id: 2, title: 'Conservation Open Studio', date: '2026-12-21', time: '11:00', place: 'Conservation Studio' },
  { id: 3, title: 'Family Workshop: Celestial Navigation', date: '2026-12-23', time: '10:00', place: 'Education Room' },
  { id: 4, title: 'Evening Recital in the Hall of Instruments', date: '2027-01-09', time: '20:00', place: 'Hall of Instruments' },
];

const staff = [
  { name: 'Ada Curator', role: 'Principal Curator', note: 'Epigraphy and Mediterranean antiquities.' },
  { name: 'Marcus Vell', role: 'Head of Conservation', note: 'Paper, parchment, stone, and textile stabilization.' },
  { name: 'Priya Raman', role: 'Chief Registrar', note: 'International loans, climate crates, and provenance.' },
  { name: 'Tomás Okonkwo', role: 'Lead Preparator', note: 'Custom mount fabrication and scientific instruments.' },
];

function viewContext(req) {
  const artifacts = db.queryAll('SELECT * FROM artifacts ORDER BY id ASC');
  const loans = db.queryAll('SELECT l.*, a.title AS artifact_title FROM loans l LEFT JOIN artifacts a ON a.id = l.artifact_id ORDER BY l.id DESC');
  const users = db.queryAll('SELECT id, username, role, name, title, affiliation, since, email FROM users ORDER BY id ASC');
  const currentUser = req.session?.userId ? db.queryOne('SELECT id, username, role, name, title, affiliation, since, email FROM users WHERE id = ?', [req.session.userId]) : null;
  const galleries = [...new Set(artifacts.map((a) => a.gallery).filter(Boolean))];
  return {
    artifacts,
    loans,
    users,
    exhibitions,
    events,
    staff,
    currentUser,
    isAdmin: currentUser?.role === 'admin' || currentUser?.role === 'staff',
    galleries,
    galleryMap: () => galleries.map((g) => ({ gallery: g, count: artifacts.filter((a) => a.gallery === g).length })),
    stats: {
      artifacts: artifacts.length,
      loans: loans.length,
      users: users.length,
      exhibitions: exhibitions.length,
      events: events.length,
    },
    flash: req.session.flash || null,
  };
}

function clearFlash(req) {
  req.session.flash = null;
}

function setFlash(req, text, kind = 'ok') {
  req.session.flash = { text, kind };
}

function requireAuth(req, res, next) {
  if (!req.session?.userId) {
    setFlash(req, 'Please sign in to access this page.', 'warn');
    return res.redirect('/login');
  }
  return next();
}

function requireCurator(req, res, next) {
  if (!req.session?.userId) {
    setFlash(req, 'Curator sign-in required.', 'warn');
    return res.redirect('/login');
  }
  const user = db.queryOne('SELECT role FROM users WHERE id = ?', [req.session.userId]);
  if (!user || !['admin', 'staff'].includes(user.role)) {
    return res.status(403).render('index', { title: 'Access Restricted', ...viewContext(req), query: '', results: null, flash: { kind: 'warn', text: 'Curatorial role required.' } });
  }
  return next();
}

// Health & Open Data REST API
app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'aurelia-museum', protected: defenderEnabled });
});

app.get('/api/v1/health', (_req, res) => {
  res.json({ ok: true, service: 'aurelia-museum', version: '3.2.0', protected: defenderEnabled });
});

app.get('/api/v1/artifacts', (req, res) => {
  const q = String(req.query.q || '').trim();
  const gallery = String(req.query.gallery || '').trim();
  let rows;
  if (q) {
    const like = `%${q}%`;
    rows = db.queryAll('SELECT * FROM artifacts WHERE title LIKE ? OR origin LIKE ? OR era LIKE ? OR description LIKE ? ORDER BY id ASC', [like, like, like, like]);
  } else if (gallery) {
    rows = db.queryAll('SELECT * FROM artifacts WHERE gallery = ? ORDER BY id ASC', [gallery]);
  } else {
    rows = db.queryAll('SELECT * FROM artifacts ORDER BY id ASC');
  }
  res.json({ count: rows.length, items: rows });
});

app.get('/api/v1/artifacts/:id', (req, res) => {
  const item = db.queryOne('SELECT * FROM artifacts WHERE id = ?', [Number(req.params.id)]);
  if (!item) return res.status(404).json({ error: 'Artifact not found' });
  return res.json(item);
});

app.get('/api/v1/exhibitions', (_req, res) => res.json({ count: exhibitions.length, items: exhibitions }));

app.get('/api/v1/loans', (_req, res) => {
  const rows = db.queryAll('SELECT l.id, l.artifact_id, a.title AS artifact_title, l.borrower, l.status, l.due_date, l.condition_note FROM loans l LEFT JOIN artifacts a ON a.id = l.artifact_id ORDER BY l.id DESC');
  res.json({ count: rows.length, items: rows });
});

app.get('/api/v1/records/:id', (req, res) => {
  if (!req.session?.userId) return res.status(401).json({ error: 'Authentication required' });
  const rec = db.queryOne('SELECT * FROM private_records WHERE id = ?', [Number(req.params.id)]);
  if (!rec) return res.status(404).json({ error: 'Record not found' });
  const user = db.queryOne('SELECT id, role FROM users WHERE id = ?', [req.session.userId]);
  if (rec.owner_id !== user.id && user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  return res.json(rec);
});

// Pages
app.get('/', (req, res) => {
  const ctx = viewContext(req);
  clearFlash(req);
  res.render('index', { title: 'Home', ...ctx, query: '', results: null });
});

app.get('/search', (req, res) => {
  const q = String(req.query.q || '').trim();
  const ctx = viewContext(req);
  clearFlash(req);
  const like = `%${q}%`;
  const results = q
    ? db.queryAll('SELECT * FROM artifacts WHERE title LIKE ? OR origin LIKE ? OR era LIKE ? OR description LIKE ? OR note LIKE ? ORDER BY id ASC', [like, like, like, like, like])
    : ctx.artifacts;
  res.render('index', { title: q ? `Search: ${q}` : 'Collection Search', ...ctx, query: q, results });
});

app.get('/collection', (req, res) => {
  const gallery = String(req.query.gallery || '').trim();
  const era = String(req.query.era || '').trim();
  const condition = String(req.query.condition || '').trim();
  const ctx = viewContext(req);
  clearFlash(req);
  let results = ctx.artifacts;
  if (gallery) results = results.filter((a) => a.gallery === gallery);
  if (era) results = results.filter((a) => a.era === era);
  if (condition) results = results.filter((a) => a.condition === condition);
  const eras = [...new Set(ctx.artifacts.map((a) => a.era))];
  const conditions = [...new Set(ctx.artifacts.map((a) => a.condition))];
  res.render('collection', { title: 'Collection', ...ctx, results, filters: { gallery, era, condition }, eras, conditions });
});

app.get('/artifact/:id', (req, res) => {
  const id = parseInt(req.params.id, 10);
  const artifact = db.queryOne('SELECT * FROM artifacts WHERE id = ?', [id]);
  const ctx = viewContext(req);
  clearFlash(req);
  if (!artifact) return res.status(404).send('<h1>404</h1><p>Artifact not found.</p>');
  res.render('artifact', { title: artifact.title, artifact, exhibitions: exhibitions.filter((e) => e.artifactIds.includes(id)), ...ctx });
});

app.get('/exhibitions', (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  res.render('exhibitions', { title: 'Exhibitions', ...ctx });
});

app.get('/exhibition/:id', (req, res) => {
  const ex = exhibitions.find((e) => e.id === parseInt(req.params.id, 10));
  const ctx = viewContext(req); clearFlash(req);
  if (!ex) return res.status(404).send('<h1>404</h1><p>Exhibition not found.</p>');
  res.render('exhibition', { title: ex.title, ex, exhibitionArtifacts: ctx.artifacts.filter((a) => ex.artifactIds.includes(a.id)), ...ctx });
});

app.get('/tickets', (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  const lookupCode = String(req.query.code || '').trim().toUpperCase();
  const lookedUp = lookupCode ? db.queryOne('SELECT * FROM tickets WHERE code = ?', [lookupCode]) : null;
  res.render('tickets', { title: 'Timed-Entry Tickets', ...ctx, lookupCode, lookedUp });
});

app.post('/tickets', (req, res) => {
  const b = req.body || {};
  const visitorName = String(b.visitor_name || '').trim();
  const visitorEmail = String(b.visitor_email || '').trim();
  const visitDate = String(b.visit_date || '').trim();
  const timeSlot = String(b.time_slot || '10:00 – 11:30').trim();
  const exhibition = String(b.exhibition || 'General Admission').trim();
  const guests = Math.min(12, Math.max(1, parseInt(b.guests, 10) || 1));
  if (!visitorName || !visitorEmail || !visitDate) {
    setFlash(req, 'Please complete all required reservation fields.', 'warn');
    return res.redirect('/tickets');
  }
  const code = 'AUR-' + crypto.randomBytes(3).toString('hex').toUpperCase();
  db.run(
    'INSERT INTO tickets (code, visitor_name, visitor_email, visit_date, time_slot, guests, exhibition, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    [code, visitorName, visitorEmail, visitDate, timeSlot, guests, exhibition, req.session?.userId || null, new Date().toISOString()]
  );
  setFlash(req, `Reservation confirmed. Your pass code is ${code}.`);
  return res.redirect(`/tickets?code=${encodeURIComponent(code)}`);
});

app.get('/ledger', (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  res.render('ledger', { title: 'Institutional Loans', ...ctx });
});

app.post('/loans/request', (req, res) => {
  const b = req.body || {};
  const artifactId = parseInt(b.artifact_id, 10);
  const borrower = String(b.borrower || '').trim();
  const contactEmail = String(b.contact_email || '').trim();
  const dueDate = String(b.due_date || '').trim();
  const conditionNote = String(b.condition_note || '').trim();
  if (!artifactId || !borrower || !contactEmail || !dueDate) {
    setFlash(req, 'Please complete all required loan application fields.', 'warn');
    return res.redirect('/ledger');
  }
  db.run(
    'INSERT INTO loans (artifact_id, borrower, contact_email, requested_by, status, due_date, condition_note) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [artifactId, borrower, contactEmail, req.session?.userId || null, 'pending', dueDate, conditionNote]
  );
  setFlash(req, `Loan application submitted for ${borrower}.`);
  return res.redirect('/ledger');
});

app.get('/wishlist', (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  const wishlist = db.queryAll('SELECT * FROM wishlist ORDER BY id DESC');
  res.render('wishlist', { title: 'Acquisitions & Reading Room', wishlist, ...ctx });
});

app.post('/wishlist', (req, res) => {
  const text = String((req.body && req.body.item) || '').trim();
  if (text) {
    db.run('INSERT INTO wishlist (text, at, by_user) VALUES (?, ?, ?)', [text, new Date().toISOString(), req.session?.userId || null]);
    setFlash(req, 'Acquisition suggestion recorded.');
  }
  res.redirect('/wishlist');
});

app.get('/visit', (req, res) => { const ctx = viewContext(req); clearFlash(req); res.render('visit', { title: 'Plan Your Visit', ...ctx }); });
app.get('/about', (req, res) => { const ctx = viewContext(req); clearFlash(req); res.render('about', { title: 'About the Museum', ...ctx }); });

// Auth & Account
app.get('/login', (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  res.render('login', { title: 'Sign in', error: req.query.error || null, ...ctx });
});

app.post('/login', (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');
  const user = db.queryOne('SELECT * FROM users WHERE username = ? AND password = ?', [username, password]);
  if (!user) return res.redirect('/login?error=Invalid+username+or+password');
  return req.session.regenerate((err) => {
    if (err) return res.redirect('/login?error=Session+error');
    req.session.userId = user.id;
    setFlash(req, `Welcome back, ${user.name}.`);
    return res.redirect('/account');
  });
});

app.get('/register', (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  res.render('register', { title: 'Create Account', error: req.query.error || null, ...ctx });
});

app.post('/register', (req, res) => {
  const b = req.body || {};
  const name = String(b.name || '').trim();
  const affiliation = String(b.affiliation || 'Independent').trim();
  const email = String(b.email || '').trim();
  const username = String(b.username || '').trim().toLowerCase();
  const password = String(b.password || '');
  if (!name || !email || !username || password.length < 6) {
    return res.redirect('/register?error=Please+complete+all+fields+(password+6%2B+chars)');
  }
  const existing = db.queryOne('SELECT id FROM users WHERE username = ?', [username]);
  if (existing) return res.redirect('/register?error=Username+is+already+taken');
  db.run(
    'INSERT INTO users (username, password, role, name, title, affiliation, since, email) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [username, password, 'member', name, 'Visiting Researcher', affiliation, '2026', email]
  );
  const created = db.queryOne('SELECT id, name FROM users WHERE username = ?', [username]);
  return req.session.regenerate(() => {
    req.session.userId = created.id;
    setFlash(req, `Account created. Welcome, ${created.name}.`);
    return res.redirect('/account');
  });
});

app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/')));

app.get('/account', requireAuth, (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  const myRecords = db.queryAll('SELECT * FROM private_records WHERE owner_id = ? ORDER BY id ASC', [req.session.userId]);
  const myTickets = db.queryAll('SELECT * FROM tickets WHERE user_id = ? OR visitor_email = ? ORDER BY id DESC', [req.session.userId, ctx.currentUser.email]);
  res.render('account', { title: 'Your Account', ...ctx, myRecords, myTickets });
});

app.post('/account/profile', requireAuth, (req, res) => {
  const b = req.body || {};
  const name = String(b.name || '').trim();
  const title = String(b.title || '').trim();
  const affiliation = String(b.affiliation || '').trim();
  const email = String(b.email || '').trim();
  if (name && email) {
    db.run('UPDATE users SET name = ?, title = ?, affiliation = ?, email = ? WHERE id = ?', [name, title, affiliation, email, req.session.userId]);
    setFlash(req, 'Profile updated.');
  }
  res.redirect('/account');
});

// Curator Admin Portal
app.get('/admin', requireCurator, (req, res) => {
  const ctx = viewContext(req); clearFlash(req);
  res.render('admin', { title: 'Curatorial Desk', ...ctx, secrets: [], claims: [], audit: [] });
});

app.post('/artifact/add', requireCurator, (req, res) => {
  const b = req.body || {};
  const title = String(b.title || 'Untitled').trim();
  const count = db.queryOne('SELECT COUNT(*) AS c FROM artifacts').c;
  db.run(
    'INSERT INTO artifacts (title, origin, era, acquired, credit, material, dimensions, condition, gallery, inventory, note, description, provenance, conservator, lastConserved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    [
      title, String(b.origin || 'Unknown'), String(b.era || 'Unknown'),
      String(b.acquired || new Date().toISOString().slice(0, 10)), String(b.credit || '—'),
      String(b.material || '—'), String(b.dimensions || '—'), String(b.condition || 'Stable'),
      String(b.gallery || 'Unassigned'), `AU.${String(count + 1).padStart(3, '0')}`,
      String(b.note || ''), String(b.description || ''), String(b.provenance || 'Recorded on accession.'),
      'Marcus Vell', new Date().toISOString().slice(0, 10),
    ]
  );
  setFlash(req, `Added ${title} to the collection.`);
  res.redirect('/admin');
});

app.post('/artifact/:id/delete', requireCurator, (req, res) => {
  const id = parseInt(req.params.id, 10);
  db.run('DELETE FROM artifacts WHERE id = ?', [id]);
  setFlash(req, `Removed artifact #${id} from catalogue.`);
  res.redirect('/admin');
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
});

async function start() {
  db = await initDatabase();
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`Aurelia Museum listening on 0.0.0.0:${port} (defender=${defenderEnabled ? 'on' : 'off'})`);
  });
}

start().catch((err) => {
  console.error('Failed to start Aurelia Museum:', err);
  process.exit(1);
});
