// =============================================================
// The Vulnerable Museum — a deliberately vulnerable app.
// Every OWASP Top 10 2025 category is planted somewhere below.
// Search for "A01" .. "A10" to find them all.
// =============================================================
const path = require("path");
const express = require("express");
const session = require("express-session");
const cookieParser = require("cookie-parser");

const app = express();

// ---------------------------------------------------------------
// A02:2025 — SECURITY MISCONFIGURATION
// - trust proxy hardcoded to 3 (too eager)
// - debug endpoint always on, exposing env and internals
// - verbose stack traces returned to the client on errors
// - session without `secure` cookie flag, weak session secret
// ---------------------------------------------------------------
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.disable("x-powered-by"); // one honest setting, so it stands out
app.set("trust proxy", 3);

const SECRET = process.env.SESSION_SECRET || "museum-secret-1234";

app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  session({
    name: "museum.sid",
    secret: SECRET,
    resave: false,
    saveUninitialized: true,
    cookie: {
      httpOnly: false, // readable by JS — invites XSS theft
      secure: false,  // A02: sends the cookie over plain HTTP too
      maxAge: 1000 * 60 * 60 * 24 * 30,
    },
  })
);

app.use((req, res, next) => {
  res.set("X-Server", "vulnerable-museum/1.0"); // information leak
  res.set("X-Powered-By-Debug", "true");
  next();
});

// ---------------------------------------------------------------
// Seed data (in-memory: the filesystem resets on every deploy,
// which is exactly the A08 integrity story we want to tell)
// ---------------------------------------------------------------
const users = [
  { id: 1, username: "curator", password: "curator123", role: "admin",  name: "Ada Curator" },
  { id: 2, username: "guard",   password: "guard123",   role: "user",   name: "Guy Guard" },
  { id: 3, username: "intern",  password: "intern123",  role: "user",   name: "Ivy Intern" },
];

let artifacts = [
  { id: 1, title: "Rosetta Fragment",      origin: "Egypt",       era: "Ptolemaic",    acquired: "1802-03-04", note: "Damaged edge, stable." },
  { id: 2, title: "Bronze Astrolabe",      origin: "Greece",      era: "Hellenistic",  acquired: "1845-07-19", note: "Do not rotate the rete." },
  { id: 3, title: "Illuminated Atlas",    origin: "Netherlands", era: "Early Modern",  acquired: "1871-01-30", note: "Foxing on folio 12." },
  { id: 4, title: "Cuneiform Tablet",      origin: "Iraq",        era: "Bronze Age",   acquired: "1899-05-11", note: "Trade ledger, 4th-millennium BC." },
  { id: 5, title: "Mechanical Orrery",    origin: "Denmark",     era: "Industrial",   acquired: "1905-11-02", note: "Winds weekly. Do not wind." },
  { id: 6, title: "Silk Star Chart",       origin: "China",       era: "Song",         acquired: "1912-09-23", note: "Ink faded at zenith." },
];

const loans = [
  { id: 1, artifactId: 2, borrower: "National Maritime Museum", due: "2026-06-30", returned: true },
  { id: 2, artifactId: 5, borrower: "Technikmuseum Wien",      due: "2026-12-31", returned: false },
];

const auditLog = []; // A09 — deliberately under-logged

// ---------------------------------------------------------------
// Views
// ---------------------------------------------------------------
app.use(express.static(path.join(__dirname, "public")));

const helpers = {
  currentUser: (req) => users.find((u) => u.id === req.session?.userId) || null,
  isAdmin: (req) => helpers.currentUser(req)?.role === "admin",
};

// ---------------------------------------------------------------
// Home — A05:2025 INJECTION
// The gallery re-renders the query through a raw `<%- %>` EJS
// tag, so a crafted search string executes in the browser.
// Try:  <script>alert(1)</script>
// ---------------------------------------------------------------
app.get("/", (req, res) => {
  res.render("index", {
    title: "The Vulnerable Museum",
    users, artifacts, loans, auditLog,
    currentUser: helpers.currentUser(req),
    isAdmin: helpers.isAdmin(req),
    stats: { artifacts: artifacts.length, loans: loans.length, users: users.length },
    query: "", results: null, where: null,
    flash: req.session.flash || null,
  });
  req.session.flash = null;
});

app.get("/health", (_req, res) => res.json({ ok: true, status: "up" }));

// ---------------------------------------------------------------
// A05 — search artifacts.  GET /search?q=...
// Both the query echo (XSS) and the "SQL" filter are raw.
// ---------------------------------------------------------------
app.get("/search", (req, res) => {
  const q = req.query.q || "";
  let results = artifacts;
  if (q) {
    // A05: naive "SQL" — string interpolation, no parameters.
    const where = `title LIKE '%${q}%' OR origin LIKE '%${q}%' OR era LIKE '%${q}%' OR note LIKE '%${q}%'`;
    results = artifacts.filter((a) =>
      `${a.title} ${a.origin} ${a.era} ${a.note}`.toLowerCase().includes(String(q).toLowerCase())
    );
    app.locals.lastWhere = where;
  }
  res.render("index", {
    title: "The Vulnerable Museum",
    users, artifacts, loans, auditLog,
    currentUser: helpers.currentUser(req),
    isAdmin: helpers.isAdmin(req),
    stats: { artifacts: artifacts.length, loans: loans.length, users: users.length },
    query: q, results, where: app.locals.lastWhere || null,
    flash: req.session.flash || null,
  });
  req.session.flash = null;
});

// ---------------------------------------------------------------
// A01:2025 BROKEN ACCESS CONTROL
// /artifact/:id renders any artifact. /admin only checks the
// session by truthiness of role — and the "edit" link is
// rendered for everyone. Also: /ledger is an admin-only page
// whose guard lives ONLY in the route handler, easy to bypass.
// ---------------------------------------------------------------
app.get("/artifact/:id", (req, res) => {
  const id = parseInt(req.params.id, 10);
  const artifact = artifacts.find((a) => a.id === id);
  if (!artifact) return res.status(404).send(render404(req, res, id));
  res.render("artifact", {
    title: artifact.title, artifact, loans,
    currentUser: helpers.currentUser(req),
    isAdmin: helpers.isAdmin(req),
    flash: req.session.flash || null,
  });
  req.session.flash = null;
});

app.get("/admin", (req, res) => {
  const user = helpers.currentUser(req);
  if (!user) { // A01: no auth at all if you simply... aren't here
    req.session.flash = { kind: "warn", text: "Sign in first — admin pages check the session, not your ID." };
    return res.redirect("/login");
  }
  // A01: role check without care; intern could edit if they knew the URL
  res.render("admin", {
    title: "Admin — Collection & Loans",
    users, artifacts, loans, auditLog,
    currentUser: user,
    isAdmin: user.role === "admin",
    flash: req.session.flash || null,
  });
  req.session.flash = null;
});

// A01: direct object reference — /delete/:id works for anyone
// who knows the id. No ownership check, no CSRF token.
app.post("/artifact/:id/delete", (req, res) => {
  const id = parseInt(req.params.id, 10);
  const idx = artifacts.findIndex((a) => a.id === id);
  if (idx >= 0) {
    const removed = artifacts.splice(idx, 1)[0];
    auditLog.unshift({ at: new Date().toISOString(), who: req.session?.userId || "anon", what: `deleted artifact ${id} (${removed.title})` });
    req.session.flash = { kind: "ok", text: `Deleted “${removed.title}”.` };
  }
  res.redirect("/admin");
});

// A01: forced browsing — /ledger shows the loan book even though
// the guard above is the only thing between it and the public.
app.get("/ledger", (req, res) => {
  res.render("ledger", {
    title: "Loan Ledger",
    loans, artifacts,
    currentUser: helpers.currentUser(req),
    isAdmin: helpers.isAdmin(req),
    flash: req.session.flash || null,
  });
  req.session.flash = null;
});

// ---------------------------------------------------------------
// A07:2025 AUTHENTICATION FAILURES
// POST /login — password compared in plain text, no rate limit,
// session id not regenerated after login, and the session
// cookie is not httpOnly/secure.
// ---------------------------------------------------------------
app.get("/login", (req, res) => {
  res.render("login", {
    title: "Sign in",
    error: req.query.error || null,
    users,
    currentUser: helpers.currentUser(req),
  });
});

app.post("/login", (req, res) => {
  const { username, password } = req.body || {};
  const user = users.find((u) => u.username === String(username || "").trim());
  if (!user || user.password !== password) {
    // A07: generic message, but the username echoes back (user enum)
    return res.redirect("/login?error=Unknown+user+or+password");
  }
  req.session.userId = user.id; // A07: session NOT regenerated -> fixation
  req.session.flash = { kind: "ok", text: `Welcome back, ${user.name}.` };
  res.redirect("/");
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

// ---------------------------------------------------------------
// A06:2025 INSECURE DESIGN
// The "wishlist" feature: anyone can add items, there is no
// approval step, no validation beyond presence, and limits are
// enforced nowhere.
// ---------------------------------------------------------------
app.get("/wishlist", (req, res) => {
  res.render("wishlist", {
    title: "Wishlist",
    wishlist: req.app.locals.wishlist || (req.app.locals.wishlist = []),
    currentUser: helpers.currentUser(req),
    isAdmin: helpers.isAdmin(req),
    flash: req.session.flash || null,
  });
  req.session.flash = null;
});

app.post("/wishlist", (req, res) => {
  const item = (req.body && req.body.item) || "";
  if (!req.app.locals.wishlist) req.app.locals.wishlist = [];
  // A06: no dedupe, no cap, no authorisation, no sanitising
  req.app.locals.wishlist.push({ text: String(item), at: new Date().toISOString(), by: req.session?.userId || null });
  req.session.flash = { kind: "ok", text: "Added to wishlist." };
  res.redirect("/wishlist");
});

// ---------------------------------------------------------------
// A10:2025 MISHANDLING OF EXCEPTIONAL CONDITIONS
// /boom/:n divides 1 by (n-1). n=1 => division by zero;
// n=abc => NaN. Neither is handled: the error middleware below
// dumps the raw stack to the browser.
// ---------------------------------------------------------------
app.get("/boom/:n", (req, res) => {
  const n = Number(req.params.n);
  const result = 100 / (n - 1);
  res.json({ n, result, checkedAt: new Date().toISOString() });
});

app.get("/timeout", async (_req, res) => {
  // A10: no timeout, no retry, no circuit breaker.
  const upstream = await new Promise((resolve) => setTimeout(() => resolve("<upstream> never actually set a deadline</upstream>"), 3000));
  res.send(`<pre>${upstream}</pre>`);
});

// A02: misconfigured debug endpoint — always on, leaks everything
app.get("/debug", (_req, res) => {
  res.json({
    env: { NODE_ENV: process.env.NODE_ENV || "production", PLATFORM: "crowther-cloud" },
    memory: process.memoryUsage(),
    sessionSecretSource: process.env.SESSION_SECRET ? "env" : "hardcoded fallback",
    lastWhere: app.locals.lastWhere || null,
    uptime: process.uptime(),
  });
});

// ---------------------------------------------------------------
// Error handling — A10 + A02 combined: raw stack traces out.
// ---------------------------------------------------------------
app.use((err, req, res, _next) => {
  console.error(err);
  res.status(err.status || 500).send(
    `<h1>${err.status || 500}</h1><pre>${err.stack || err.message}</pre>`
  );
});

// 404 — same story: leaks the path and available routes
function render404(_req, _res, id) {
  return `<h1>404</h1><p>No artifact with id <code>${escapeHtml(String(id))}</code>.</p>
    <p>Routes: / , /search?q= , /artifact/:id , /ledger , /wishlist , /login , /admin , /debug , /boom/:n , /timeout , /health</p>`;
}
function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------------------------------------------------------------
// A09:2025 SECURITY LOGGING & ALERTING FAILURES
// Errors are console.error'd but never stored or alerted; the
// audit log only records explicit deletes; login failures are
// silent. Nothing here would page anyone.
// ---------------------------------------------------------------

const port = Number(process.env.PORT) || 3000;
app.listen(port, "0.0.0.0", () => {
  console.log(`Vulnerable Museum listening on 0.0.0.0:${port}`);
});
