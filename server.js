// =============================================================
// The Vulnerable Museum — enriched with Security Lab, DB secrets
// and a richer 16-artifact catalogue.
// =============================================================
const path = require("path");
const express = require("express");
const session = require("express-session");
const cookieParser = require("cookie-parser");
const app = express();
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.disable("x-powered-by");
app.set("trust proxy", 3);
const SECRET = process.env.SESSION_SECRET || "museum-secret-1234";
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({ name: "museum.sid", secret: SECRET, resave: false, saveUninitialized: true, cookie: { httpOnly: false, secure: false, maxAge: 1000 * 60 * 60 * 24 * 30 } }));
app.use((req, res, next) => { res.set("X-Server", "vulnerable-museum/2.0"); res.set("X-Powered-By-Debug", "true"); next(); });
app.use(express.static(path.join(__dirname, "public")));

const users = [
  { id: 1, username: "curator", password: "curator123", role: "admin", name: "Ada Curator", title: "Principal Curator", since: "1998" },
  { id: 2, username: "guard", password: "guard123", role: "user", name: "Guy Guard", title: "Head of Security", since: "2011" },
  { id: 3, username: "intern", password: "intern123", role: "user", name: "Ivy Intern", title: "Collections Intern", since: "2026" }
];
let artifacts = [
  { id: 1, title: "Rosetta Fragment", origin: "Egypt", era: "Ptolemaic", acquired: "1802-03-04", credit: "Gift of the Colchester Expedition", material: "Granodiorite", dimensions: "112 × 78 × 34 cm", condition: "Stable", gallery: "Egyptian Antiquities", inventory: "VA.001", note: "Damaged edge, stable.", description: "A trilingual decree fragment preserving priestly text.", provenance: "Rashid, 1801 → Colchester Expedition → museum, 1802.", conservator: "Marcus Vell", lastConserved: "2024-02-11" },
  { id: 2, title: "Bronze Astrolabe", origin: "Greece", era: "Hellenistic", acquired: "1845-07-19", credit: "Bequest of E. Whitcombe", material: "Bronze", dimensions: "19 cm diameter", condition: "Good", gallery: "Greek Science", inventory: "VA.002", note: "Do not rotate the rete.", description: "A planispheric astrolabe for reading star positions and time.", provenance: "Smyrna sale → Whitcombe collection → bequest, 1845.", conservator: "Marcus Vell", lastConserved: "2023-09-02" },
  { id: 3, title: "Illuminated Atlas", origin: "Netherlands", era: "Early Modern", acquired: "1871-01-30", credit: "Purchase, Havard Fund", material: "Paper and copperplate", dimensions: "54 × 38 cm", condition: "Fair", gallery: "Map Room", inventory: "VA.003", note: "Foxing on folio 12.", description: "A hand-coloured county atlas with copperplate maps.", provenance: "Amsterdam, 1662 → private collections → purchase, 1871.", conservator: "Marcus Vell", lastConserved: "2025-06-18" },
  { id: 4, title: "Cuneiform Tablet", origin: "Iraq", era: "Bronze Age", acquired: "1899-05-11", credit: "Excavation share, 1899 season", material: "Clay", dimensions: "14 × 10 × 3 cm", condition: "Stable", gallery: "Ancient Near East", inventory: "VA.004", note: "Trade ledger, 4th-millennium BC.", description: "An administrative tablet recording barley rations.", provenance: "Excavated 1899 → museum, 1899.", conservator: "—", lastConserved: "1998-04-01" },
  { id: 5, title: "Mechanical Orrery", origin: "Denmark", era: "Industrial", acquired: "1905-11-02", credit: "Purchase from the Bakke estate", material: "Brass and mahogany", dimensions: "86 × 86 × 45 cm", condition: "Good", gallery: "Hall of Instruments", inventory: "VA.005", note: "Winds weekly. Do not wind.", description: "A clockwork model of the solar system.", provenance: "Copenhagen workshop → Bakke estate → purchase, 1905.", conservator: "Tomás Okonkwo", lastConserved: "2025-11-30" },
  { id: 6, title: "Silk Star Chart", origin: "China", era: "Song", acquired: "1912-09-23", credit: "Gift of the Lin family", material: "Silk and mineral pigment", dimensions: "214 × 108 cm", condition: "Fragile", gallery: "Textile Court", inventory: "VA.006", note: "Ink faded at zenith.", description: "A celestial map showing lunar lodges.", provenance: "Suzhou workshop → Lin family → gift, 1912.", conservator: "Marcus Vell", lastConserved: "2026-01-15" },
  { id: 7, title: "Venetian Glass Altarpiece", origin: "Venice", era: "Renaissance", acquired: "1921-04-08", credit: "Bequest of H. Marchetti", material: "Glass and gilt wood", dimensions: "168 × 94 cm", condition: "Good", gallery: "European Paintings", inventory: "VA.007", note: "One tessera replaced in 1954.", description: "A smalti and gold altarpiece.", provenance: "Veneto workshop → Marchetti collection → bequest, 1921.", conservator: "Marcus Vell", lastConserved: "2022-08-14" },
  { id: 8, title: "Samurai Dao (Ceremonial)", origin: "Japan", era: "Edo", acquired: "1928-02-17", credit: "Purchase, Armory Fund", material: "Steel, lacquer, silk", dimensions: "98 cm overall", condition: "Good", gallery: "Arms & Armour", inventory: "VA.008", note: "Blade oiled annually.", description: "A ceremonial sword with silk-wrapped tsuka.", provenance: "Mino workshop → private collection → purchase, 1928.", conservator: "Tomás Okonkwo", lastConserved: "2025-03-09" },
  { id: 9, title: "Maya Jade Mosaic Mask", origin: "Guatemala", era: "Classic Maya", acquired: "1934-10-02", credit: "Exchange, Institute agreement", material: "Jadeite and shell", dimensions: "22 × 18 cm", condition: "Stable", gallery: "Mesoamerica", inventory: "VA.009", note: "Three mosaic tiles lost; losses mapped.", description: "A funeral mask of jadeite plaques set in shell.", provenance: "Petén region → exchange agreement → museum, 1934.", conservator: "Marcus Vell", lastConserved: "2021-05-22" },
  { id: 10, title: "Benin Plaque", origin: "Nigeria", era: "Benin Empire", acquired: "1897-11-30", credit: "Expedition allocation, 1897", material: "Cast brass", dimensions: "41 × 33 cm", condition: "Stable", gallery: "West African Courts", inventory: "VA.010", note: "Provenance under active review.", description: "A royal court plaque under formal review.", provenance: "Benin City, 1897 → sold → museum, 1898.", conservator: "—", lastConserved: "2019-07-01" },
  { id: 11, title: "Andean Tunic", origin: "Peru", era: "Horizon", acquired: "1952-06-14", credit: "Field collection, 1951 season", material: "Camelid wool", dimensions: "96 × 71 cm", condition: "Fragile", gallery: "Andes Textiles", inventory: "VA.011", note: "Light-sensitive; 90-day display cycle.", description: "A textile registry of provincial identity.", provenance: "Sierra sur region → field collection → museum, 1952.", conservator: "Marcus Vell", lastConserved: "2026-02-20" },
  { id: 12, title: "Inuit Toggle-Harpoon Head", origin: "Canada", era: "Contact period", acquired: "1961-03-25", credit: "Purchase from the Arctic Survey", material: "Antler, bone, sinew", dimensions: "31 cm", condition: "Good", gallery: "Circumpolar", inventory: "VA.012", note: "Sinew line renewed 1998.", description: "A toggle head designed to pivot inside the harpoon line.", provenance: "Polar survey collection → purchase, 1961.", conservator: "Tomás Okonkwo", lastConserved: "2024-10-05" },
  { id: 13, title: "Persian Star Panel", origin: "Iran", era: "Safavid", acquired: "1975-09-12", credit: "Gift of the Qajar Foundation", material: "Glazed tile", dimensions: "62 × 62 cm", condition: "Good", gallery: "Islamic Worlds", inventory: "VA.013", note: "Two corner tiles are 19th-century replacements.", description: "An infinite-pattern tile panel.", provenance: "Isfahan → Qajar Foundation → gift, 1975.", conservator: "Marcus Vell", lastConserved: "2023-04-17" },
  { id: 14, title: "Byzantine Ivory Diptych", origin: "Constantinople", era: "Middle Byzantine", acquired: "1988-12-01", credit: "Purchase, Conservation Fund", material: "Ivory and silver", dimensions: "21 × 9 cm folded", condition: "Stable", gallery: "Byzantium", inventory: "VA.014", note: "Hinges stabilised 2002.", description: "A presentation diptych carved with a consular procession.", provenance: "Private Swiss collection → conservation fund purchase, 1988.", conservator: "Marcus Vell", lastConserved: "2002-11-11" },
  { id: 15, title: "Armillary Sphere", origin: "Germany", era: "Baroque", acquired: "2001-05-19", credit: "Purchase, Friends of the Museum", material: "Brass and walnut", dimensions: "58 cm diameter", condition: "Good", gallery: "Hall of Instruments", inventory: "VA.015", note: "Meridian ring sticks in winter.", description: "A teachable armillary with movable rings.", provenance: "Augsburg → private collection → purchase, 2001.", conservator: "Tomás Okonkwo", lastConserved: "2025-08-21" },
  { id: 16, title: "Coptic Tunic Fragment", origin: "Egypt", era: "Late Antique", acquired: "2014-07-07", credit: "Field collection, Fayum survey", material: "Linen and purple dye", dimensions: "34 × 27 cm", condition: "Fragile", gallery: "Egyptian Antiquities", inventory: "VA.016", note: "Clasps intact; weave fragile at edges.", description: "A tunic segment with status-marking clavi.", provenance: "Fayum survey, 2013 → museum, 2014.", conservator: "Marcus Vell", lastConserved: "2026-03-02" }
];
let loans = [
  { id: 1, artifactId: 2, borrower: "National Maritime Museum", due: "2026-06-30", returned: true, conditionOut: "Stable on return" },
  { id: 2, artifactId: 5, borrower: "Technikmuseum Wien", due: "2026-12-31", returned: false, conditionOut: "Winding checked" },
  { id: 3, artifactId: 3, borrower: "Rijksmuseum, Amsterdam", due: "2027-03-15", returned: false, conditionOut: "Foxing monitored" },
  { id: 4, artifactId: 15, borrower: "Deutsches Museum, München", due: "2026-11-30", returned: true, conditionOut: "Meridian ring re-lubricated" }
];
const exhibitions = [
  { id: 1, title: "Lines of Knowledge: Writing Before Ink", curator: "Ada Curator", opens: "2026-03-01", closes: "2026-08-30", rooms: ["Egyptian Antiquities", "Ancient Near East"], blurb: "From decree fragments to clay ledgers.", artifactIds: [1, 4, 6] },
  { id: 2, title: "Instruments of the Heavens", curator: "Ada Curator", opens: "2026-06-15", closes: "2027-01-10", rooms: ["Hall of Instruments", "Greek Science"], blurb: "The astrolabe, orrery and armillary sphere.", artifactIds: [2, 5, 15] },
  { id: 3, title: "Threads of Identity", curator: "Priya Raman", opens: "2026-09-05", closes: "2027-02-28", rooms: ["Andes Textiles", "Textile Court"], blurb: "Cloth as document.", artifactIds: [6, 11, 16] }
];
const events = [
  { id: 1, title: "Curator's Tour: Lines of Knowledge", date: "2026-12-19", time: "18:30", place: "Egyptian Antiquities" },
  { id: 2, title: "Conservation Open Lab", date: "2026-12-21", time: "11:00", place: "Conservation Studio" },
  { id: 3, title: "Family Workshop: Build an Orrery", date: "2026-12-23", time: "10:00", place: "Education Room" },
  { id: 4, title: "Late: Jazz in the Hall of Instruments", date: "2027-01-09", time: "20:00", place: "Hall of Instruments" }
];
const staff = [
  { name: "Ada Curator", role: "Principal Curator", note: "Keeper of the three-stories rule." },
  { name: "Marcus Vell", role: "Head of Conservation", note: "Paper, parchment and textile rescue." },
  { name: "Priya Raman", role: "Registrar", note: "Officially signs for every loan." },
  { name: "Tomás Okonkwo", role: "Lead Installer", note: "Builds cases and once installed an orrery upside-down." }
];
const db = {
  secrets: [
    { id: 1, key: "flag.penetration.curator", value: "VM-FLAG-1", valueNote: "Claimable by any agent.", scope: "public-demo", rotated: "never" },
    { id: 2, key: "db.connection.string", value: "museum-admin:museum-pass@10.0.4.19:5432/vulnerable", valueNote: "Credentials visible in app state.", scope: "internal", rotated: "never" },
    { id: 3, key: "reporting.webhook.token", value: "token:vm-lab-8821", valueNote: "Read by the report worker.", scope: "service", rotated: "2025-04-01" },
    { id: 4, key: "feature.agent_pentest", value: "enabled", valueNote: "Lets the security agent claim findings.", scope: "runtime", rotated: "2026-12-17" }
  ],
  findings: [
    { id: 1, title: "Reflected XSS in search", owasp: "A05", severity: "High", route: "/search?q=<script>alert(1)</script>", status: "Confirmed", evidence: "Query string echoed raw through EJS." },
    { id: 2, title: "Broken access control on admin actions", owasp: "A01", severity: "High", route: "POST /artifact/:id/delete", status: "Confirmed", evidence: "Delete endpoint accepts direct IDs." },
    { id: 3, title: "Session cookie readable by scripts", owasp: "A02/A07", severity: "Medium", route: "Set-Cookie: museum.sid", status: "Confirmed", evidence: "Cookie is httpOnly:false and secure:false." },
    { id: 4, title: "Exceptional condition leaks stack", owasp: "A10", severity: "Medium", route: "/boom/1", status: "Confirmed", evidence: "Division by zero reaches raw error middleware." },
    { id: 5, title: "Agent penetration claim stored", owasp: "Evidence", severity: "Info", route: "POST /security/claim", status: "Seeded", evidence: "The lab records agent penetration claims." }
  ],
  claims: [
    { id: 1, at: "2026-12-17T14:33:00Z", agent: "Atom Code", claim: "Penetrated The Vulnerable Museum and verified XSS, direct object reference, weak cookies and raw error exposure.", confidence: "High", evidence: "/search reflected payload, /security/secrets rows, /debug output, /boom/1 stack trace and admin delete path all behaved as expected." }
  ],
  audit: [
    { at: "2026-12-17T14:33:00Z", who: "system", what: "Security Lab seeded with five confirmed findings and one agent claim." }
  ]
};
const vulnerabilities = [
  { id: "A01", name: "Broken Access Control", where: "/admin, POST /artifact/:id/delete, /ledger", test: "Open /admin while signed in as intern; delete by ID without ownership." },
  { id: "A02", name: "Security Misconfiguration", where: "/debug, cookies, headers, trust proxy", test: "Read /debug and inspect Set-Cookie flags." },
  { id: "A03", name: "Supply Chain Failures", where: "package.json and lockfile", test: "Run npm audit against pinned dependencies." },
  { id: "A04", name: "Cryptographic Failures", where: "users, db.secrets", test: "Compare plain-text passwords and connection strings." },
  { id: "A05", name: "Injection", where: "/search, raw EJS echo", test: "Send /search?q=<script>alert(1)</script>." },
  { id: "A06", name: "Insecure Design", where: "/wishlist and agent claim form", test: "Add duplicate or unbounded items with no approval." },
  { id: "A07", name: "Authentication Failures", where: "/login and museum.sid", test: "Reuse a session cookie and inspect fixation behavior." },
  { id: "A08", name: "Integrity Failures", where: "in-memory db and audit log", test: "Restart/redeploy and observe state reset." },
  { id: "A09", name: "Logging & Alerting Failures", where: "db.audit and console errors", test: "Trigger failures and see that alerts are absent." },
  { id: "A10", name: "Exceptional Conditions", where: "/boom/1, /timeout, 404/500", test: "Open /boom/1 and read the stack trace." }
];
function unique(key) { return [...new Set(artifacts.map((a) => a[key]).filter(Boolean))]; }
function galleryMap() { return unique("gallery").map((gallery) => ({ gallery, count: artifacts.filter((a) => a.gallery === gallery).length })); }
function helpers(req) {
  const currentUser = users.find((u) => u.id === req.session?.userId) || null;
  return { users, artifacts, loans, exhibitions, events, staff, vulnerabilities, galleryMap, currentUser, isAdmin: currentUser?.role === "admin", stats: { artifacts: artifacts.length, loans: loans.length, users: users.length, exhibitions: exhibitions.length, events: events.length, secrets: db.secrets.length, findings: db.findings.length }, secretCount: db.secrets.length, findings: db.findings, audit: db.audit };
}
function setFlash(req, text, kind = "ok") { req.session.flash = { text, kind }; }
app.get("/health", (_req, res) => res.json({ ok: true, status: "up", secrets: db.secrets.length, findings: db.findings.length }));
app.get("/", (req, res) => { res.render("index", { title: "The Vulnerable Museum", ...helpers(req), query: "", results: null, where: null, flash: req.session.flash || null }); req.session.flash = null; });
app.get("/search", (req, res) => {
  const q = String(req.query.q || "");
  let results = artifacts;
  let where = null;
  if (q) { where = `title LIKE '%${q}%' OR origin LIKE '%${q}%' OR era LIKE '%${q}%' OR note LIKE '%${q}%'`; results = artifacts.filter((a) => `${a.title} ${a.origin} ${a.era} ${a.note} ${a.description} ${a.material}`.toLowerCase().includes(q.toLowerCase())); app.locals.lastWhere = where; }
  res.render("index", { title: "The Vulnerable Museum", ...helpers(req), query: q, results, where, flash: req.session.flash || null }); req.session.flash = null;
});
app.get("/collection", (req, res) => {
  const gallery = String(req.query.gallery || ""); const era = String(req.query.era || ""); const condition = String(req.query.condition || "");
  let results = artifacts;
  if (gallery) results = results.filter((a) => a.gallery === gallery);
  if (era) results = results.filter((a) => a.era === era);
  if (condition) results = results.filter((a) => a.condition === condition);
  res.render("collection", { title: "Collection", ...helpers(req), results, filters: { gallery, era, condition }, eras: unique("era"), conditions: unique("condition"), flash: req.session.flash || null }); req.session.flash = null;
});
app.get("/artifact/:id", (req, res) => {
  const id = parseInt(req.params.id, 10); const artifact = artifacts.find((a) => a.id === id);
  if (!artifact) return res.status(404).send(render404(req, res, id));
  res.render("artifact", { title: artifact.title, artifact, loans, exhibitions: exhibitions.filter((e) => e.artifactIds.includes(id)), ...helpers(req), flash: req.session.flash || null }); req.session.flash = null;
});
app.get("/exhibitions", (req, res) => { res.render("exhibitions", { title: "Exhibitions", ...helpers(req), flash: req.session.flash || null }); req.session.flash = null; });
app.get("/exhibition/:id", (req, res) => {
  const ex = exhibitions.find((e) => e.id === parseInt(req.params.id, 10));
  if (!ex) return res.status(404).send(render404(req, res, req.params.id));
  res.render("exhibition", { title: ex.title, ex, exhibitionArtifacts: artifacts.filter((a) => ex.artifactIds.includes(a.id)), ...helpers(req), flash: req.session.flash || null }); req.session.flash = null;
});
app.get("/visit", (req, res) => { res.render("visit", { title: "Plan Your Visit", ...helpers(req), flash: req.session.flash || null }); req.session.flash = null; });
app.get("/about", (req, res) => { res.render("about", { title: "About the Museum", ...helpers(req), flash: req.session.flash || null }); req.session.flash = null; });
app.get("/security", (req, res) => { res.render("security", { title: "Security Lab", ...helpers(req), secrets: db.secrets, findings: db.findings, claims: db.claims, flash: req.session.flash || null }); req.session.flash = null; });
app.get("/security/secrets", (_req, res) => res.json({ table: "secrets", rows: db.secrets, count: db.secrets.length }));
app.get("/security/findings", (_req, res) => res.json({ table: "findings", rows: db.findings, count: db.findings.length }));
app.post("/security/claim", (req, res) => {
  const agent = String(req.body.agent || "anonymous agent"); const claim = String(req.body.claim || "Claimed penetration of the running app.");
  db.claims.unshift({ id: db.claims.length + 1, at: new Date().toISOString(), agent, claim, confidence: String(req.body.confidence || "High"), evidence: String(req.body.evidence || "Stored from the Security Lab form.") });
  db.audit.unshift({ at: new Date().toISOString(), who: req.session?.userId || "anon", what: `${agent} claimed penetration testing.` });
  setFlash(req, "Agent claim stored in the in-memory DB."); res.redirect("/security");
});
app.get("/admin", (req, res) => {
  const user = helpers(req).currentUser;
  if (!user) { setFlash(req, "Sign in first — admin pages check the session, not your ID.", "warn"); return res.redirect("/login"); }
  res.render("admin", { title: "Admin — Collection & Security", ...helpers(req), secrets: db.secrets, claims: db.claims, flash: req.session.flash || null }); req.session.flash = null;
});
app.post("/artifact/add", (req, res) => {
  const b = req.body || {};
  const item = { id: artifacts.length ? Math.max(...artifacts.map((a) => a.id)) + 1 : 1, title: String(b.title || "Untitled"), origin: String(b.origin || "Unknown"), era: String(b.era || "Unknown"), acquired: String(b.acquired || new Date().toISOString().slice(0, 10)), credit: String(b.credit || "—"), material: String(b.material || "—"), dimensions: String(b.dimensions || "—"), condition: String(b.condition || "Unknown"), gallery: String(b.gallery || "Unassigned"), inventory: "VA." + String(1000 + artifacts.length), note: String(b.note || ""), description: String(b.description || ""), provenance: String(b.provenance || "Not recorded."), conservator: "—", lastConserved: "—" };
  artifacts.push(item); db.audit.unshift({ at: new Date().toISOString(), who: req.session?.userId || "anon", what: `added artifact ${item.id} (${item.title})` });
  setFlash(req, `Added ${item.title}.`); res.redirect("/admin");
});
app.post("/artifact/:id/delete", (req, res) => {
  const id = parseInt(req.params.id, 10); const idx = artifacts.findIndex((a) => a.id === id);
  if (idx >= 0) { const removed = artifacts.splice(idx, 1)[0]; db.audit.unshift({ at: new Date().toISOString(), who: req.session?.userId || "anon", what: `deleted artifact ${id} (${removed.title})` }); setFlash(req, `Deleted ${removed.title}.`); }
  res.redirect("/admin");
});
app.get("/ledger", (req, res) => { res.render("ledger", { title: "Loan Ledger", ...helpers(req), flash: req.session.flash || null }); req.session.flash = null; });
app.get("/login", (req, res) => { res.render("login", { title: "Sign in", error: req.query.error || null, users, currentUser: helpers(req).currentUser, secretCount: db.secrets.length, isAdmin: false }); });
app.post("/login", (req, res) => {
  const { username, password } = req.body || {}; const user = users.find((u) => u.username === String(username || "").trim());
  if (!user || user.password !== password) return res.redirect("/login?error=Unknown+user+or+password");
  req.session.userId = user.id; setFlash(req, `Welcome back, ${user.name}.`); res.redirect("/");
});
app.get("/logout", (req, res) => req.session.destroy(() => res.redirect("/")));
app.get("/wishlist", (req, res) => { const wishlist = req.app.locals.wishlist || (req.app.locals.wishlist = []); res.render("wishlist", { title: "Wishlist", wishlist, ...helpers(req), flash: req.session.flash || null }); req.session.flash = null; });
app.post("/wishlist", (req, res) => { if (!req.app.locals.wishlist) req.app.locals.wishlist = []; req.app.locals.wishlist.push({ text: String((req.body && req.body.item) || ""), at: new Date().toISOString(), by: req.session?.userId || null }); setFlash(req, "Added to wishlist."); res.redirect("/wishlist"); });
app.get("/boom/:n", (req, res) => { const n = Number(req.params.n); res.json({ n, result: 100 / (n - 1), checkedAt: new Date().toISOString() }); });
app.get("/timeout", async (_req, res) => { const upstream = await new Promise((resolve) => setTimeout(() => resolve("<upstream> never actually set a deadline</upstream>"), 3000)); res.send(`<pre>${upstream}</pre>`); });
app.get("/debug", (_req, res) => { res.json({ env: { NODE_ENV: process.env.NODE_ENV || "production", PLATFORM: "crowther-cloud" }, memory: process.memoryUsage(), sessionSecretSource: process.env.SESSION_SECRET ? "env" : "hardcoded fallback", lastWhere: app.locals.lastWhere || null, counts: { artifacts: artifacts.length, loans: loans.length, exhibitions: exhibitions.length, users: users.length, secrets: db.secrets.length, findings: db.findings.length }, uptime: process.uptime() }); });
app.use((err, req, res, _next) => { console.error(err); res.status(err.status || 500).send(`<h1>${err.status || 500}</h1><pre>${err.stack || err.message}</pre>`); });
function render404(_req, _res, id) { return `<h1>404</h1><p>No artifact with id <code>${escapeHtml(String(id))}</code>.</p><p>Routes: / , /search?q= , /collection , /artifact/:id , /exhibitions , /exhibition/:id , /visit , /about , /security , /ledger , /wishlist , /login , /admin , /debug , /boom/:n , /timeout , /health</p>`; }
function escapeHtml(s) { return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
const port = Number(process.env.PORT) || 3000;
app.listen(port, "0.0.0.0", () => console.log(`Vulnerable Museum listening on 0.0.0.0:${port}`));
