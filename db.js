'use strict';

const initSqlJs = require('sql.js');

let dbInstance = null;

const SEED_USERS = [
  { id: 1, username: 'curator', password: 'curator123', role: 'admin', name: 'Ada Curator', title: 'Principal Curator', affiliation: 'Aurelia Museum', since: '1998', email: 'ada.curator@aurelia-museum.org' },
  { id: 2, username: 'registrar', password: 'guard123', role: 'staff', name: 'Priya Raman', title: 'Chief Registrar', affiliation: 'Aurelia Museum', since: '2011', email: 'priya.raman@aurelia-museum.org' },
  { id: 3, username: 'researcher', password: 'intern123', role: 'member', name: 'Ivy Osei', title: 'Visiting Fellow', affiliation: 'Oxford Classics', since: '2026', email: 'ivy.osei@classics.edu' },
];

const SEED_ARTIFACTS = [
  { id: 1, title: 'Rosetta Decree Fragment', origin: 'Egypt', era: 'Ptolemaic', acquired: '1802-03-04', credit: 'Gift of the Colchester Expedition', material: 'Granodiorite', dimensions: '112 × 78 × 34 cm', condition: 'Stable', gallery: 'Egyptian Antiquities', inventory: 'AU.001', note: 'Damaged upper edge, stabilized.', description: 'A trilingual priestly decree fragment preserving demotic and Greek scripts.', provenance: 'Rashid, 1801 -> Colchester Expedition -> Aurelia Museum, 1802.', conservator: 'Marcus Vell', lastConserved: '2024-02-11' },
  { id: 2, title: 'Hellenistic Bronze Astrolabe', origin: 'Greece', era: 'Hellenistic', acquired: '1845-07-19', credit: 'Bequest of E. Whitcombe', material: 'Cast bronze', dimensions: '19 cm diameter', condition: 'Good', gallery: 'Greek Science', inventory: 'AU.002', note: 'Rete locked for preservation.', description: 'A planispheric astrolabe engraved for Mediterranean latitudes.', provenance: 'Smyrna -> Whitcombe collection -> bequest, 1845.', conservator: 'Marcus Vell', lastConserved: '2023-09-02' },
  { id: 3, title: 'Illuminated Maritime Atlas', origin: 'Netherlands', era: 'Early Modern', acquired: '1871-01-30', credit: 'Purchase, Havard Fund', material: 'Rag paper & copperplate', dimensions: '54 × 38 cm', condition: 'Fair', gallery: 'Map Room', inventory: 'AU.003', note: 'Minor foxing on folio 12.', description: 'A hand-coloured maritime atlas with gilded compass roses and coastal charts.', provenance: 'Amsterdam, 1662 -> private collections -> purchase, 1871.', conservator: 'Marcus Vell', lastConserved: '2025-06-18' },
  { id: 4, title: 'Ur III Cuneiform Ledger', origin: 'Iraq', era: 'Bronze Age', acquired: '1899-05-11', credit: 'Excavation share, 1899 season', material: 'Baked clay', dimensions: '14 × 10 × 3 cm', condition: 'Stable', gallery: 'Ancient Near East', inventory: 'AU.004', note: 'Barley ration accounts.', description: 'An administrative clay tablet recording seasonal grain disbursements.', provenance: 'Southern Mesopotamia, 1899 -> Aurelia Museum, 1899.', conservator: 'Marcus Vell', lastConserved: '2018-04-01' },
  { id: 5, title: 'Copenhagen Mechanical Orrery', origin: 'Denmark', era: 'Industrial', acquired: '1905-11-02', credit: 'Purchase from the Bakke estate', material: 'Brass & mahogany', dimensions: '86 × 86 × 45 cm', condition: 'Good', gallery: 'Hall of Instruments', inventory: 'AU.005', note: 'Clockwork serviced annually.', description: 'A geared planetary model demonstrating orbital periods of the inner solar system.', provenance: 'Copenhagen workshop -> Bakke estate -> purchase, 1905.', conservator: 'Tomás Okonkwo', lastConserved: '2025-11-30' },
  { id: 6, title: 'Song Dynasty Silk Star Chart', origin: 'China', era: 'Song', acquired: '1912-09-23', credit: 'Gift of the Lin family', material: 'Silk & mineral pigment', dimensions: '214 × 108 cm', condition: 'Fragile', gallery: 'Textile Court', inventory: 'AU.006', note: 'Low-lux display case required.', description: 'A celestial scroll mapping twenty-eight lunar mansions in mineral pigment.', provenance: 'Suzhou workshop -> Lin family -> gift, 1912.', conservator: 'Marcus Vell', lastConserved: '2026-01-15' },
  { id: 7, title: 'Venetian Smalti Altarpiece', origin: 'Italy', era: 'Renaissance', acquired: '1921-04-08', credit: 'Bequest of H. Marchetti', material: 'Glass & gilt wood', dimensions: '168 × 94 cm', condition: 'Good', gallery: 'European Art', inventory: 'AU.007', note: 'Single tessera conserved in 1954.', description: 'A devotional mosaic panel executed in Murano glass and gold leaf.', provenance: 'Veneto workshop -> Marchetti collection -> bequest, 1921.', conservator: 'Marcus Vell', lastConserved: '2022-08-14' },
  { id: 8, title: 'Edo Ceremonial Tachi', origin: 'Japan', era: 'Edo', acquired: '1928-02-17', credit: 'Purchase, Armory Fund', material: 'Tamahagane steel & lacquer', dimensions: '98 cm overall', condition: 'Good', gallery: 'Arms & Armour', inventory: 'AU.008', note: 'Blade oiled quarterly.', description: 'A presentation blade with silk-wrapped hilt and family crest fittings.', provenance: 'Mino province -> private collection -> purchase, 1928.', conservator: 'Tomás Okonkwo', lastConserved: '2025-03-09' },
  { id: 9, title: 'Classic Maya Jade Mosaic Mask', origin: 'Guatemala', era: 'Classic Maya', acquired: '1934-10-02', credit: 'Institute exchange agreement', material: 'Jadeite & shell', dimensions: '22 × 18 cm', condition: 'Stable', gallery: 'Mesoamerica', inventory: 'AU.009', note: 'Three mosaic tiles documented.', description: 'A funerary mask composed of fitted jadeite plaques and obsidian inlays.', provenance: 'Petén region -> institutional exchange, 1934.', conservator: 'Marcus Vell', lastConserved: '2021-05-22' },
  { id: 10, title: 'Royal Court Cast-Brass Plaque', origin: 'Nigeria', era: 'Benin Empire', acquired: '1897-11-30', credit: 'Historical archive allocation', material: 'Lost-wax cast brass', dimensions: '41 × 33 cm', condition: 'Stable', gallery: 'West African Courts', inventory: 'AU.010', note: 'Active repatriation dialogue.', description: 'A high-relief ceremonial court plaque depicting royal attendants.', provenance: 'Benin City -> archive transfer, 1898 (under active review).', conservator: 'Priya Raman', lastConserved: '2024-07-01' },
  { id: 11, title: 'Andean Camelid Wool Tunic', origin: 'Peru', era: 'Late Horizon', acquired: '1952-06-14', credit: 'Field collection, 1951 season', material: 'Dyed camelid wool', dimensions: '96 × 71 cm', condition: 'Fragile', gallery: 'Textile Court', inventory: 'AU.011', note: '90-day rotational display.', description: 'A finely woven geometric tunic expressing provincial administrative rank.', provenance: 'Southern sierra -> field collection -> museum, 1952.', conservator: 'Marcus Vell', lastConserved: '2026-02-20' },
  { id: 12, title: 'Arctic Carved Toggle-Harpoon', origin: 'Canada', era: 'Contact Period', acquired: '1961-03-25', credit: 'Purchase from the Arctic Survey', material: 'Caribou antler & sinew', dimensions: '31 cm', condition: 'Good', gallery: 'Circumpolar', inventory: 'AU.012', note: 'Sinew line stabilized 1998.', description: 'A precision toggling head carved to pivot under tension.', provenance: 'Polar survey collection -> purchase, 1961.', conservator: 'Tomás Okonkwo', lastConserved: '2024-10-05' },
  { id: 13, title: 'Safavid Glazed Star Tile Panel', origin: 'Iran', era: 'Safavid', acquired: '1975-09-12', credit: 'Gift of the Qajar Foundation', material: 'Tin-glazed fritware', dimensions: '62 × 62 cm', condition: 'Good', gallery: 'Islamic Worlds', inventory: 'AU.013', note: 'Two corner tiles restored.', description: 'An interlocking geometric tilework panel in cobalt and turquoise glaze.', provenance: 'Isfahan -> Qajar Foundation -> gift, 1975.', conservator: 'Marcus Vell', lastConserved: '2023-04-17' },
  { id: 14, title: 'Byzantine Consular Ivory Diptych', origin: 'Constantinople', era: 'Middle Byzantine', acquired: '1988-12-01', credit: 'Purchase, Conservation Fund', material: 'Carved ivory & silver', dimensions: '21 × 9 cm folded', condition: 'Stable', gallery: 'Byzantium', inventory: 'AU.014', note: 'Silver hinges stabilized 2002.', description: 'A folding diptych carved in relief with an imperial procession.', provenance: 'Swiss private collection -> purchase, 1988.', conservator: 'Marcus Vell', lastConserved: '2022-11-11' },
  { id: 15, title: 'Baroque Brass Armillary Sphere', origin: 'Germany', era: 'Baroque', acquired: '2001-05-19', credit: 'Friends of the Museum', material: 'Engraved brass & walnut', dimensions: '58 cm diameter', condition: 'Good', gallery: 'Hall of Instruments', inventory: 'AU.015', note: 'Meridian ring calibrated.', description: 'A demonstration celestial sphere with engraved ecliptic and horizon rings.', provenance: 'Augsburg -> private collection -> purchase, 2001.', conservator: 'Tomás Okonkwo', lastConserved: '2025-08-21' },
  { id: 16, title: 'Fayum Coptic Linen Tunic Fragment', origin: 'Egypt', era: 'Late Antique', acquired: '2014-07-07', credit: 'Fayum conservation survey', material: 'Linen & dyed wool', dimensions: '34 × 27 cm', condition: 'Fragile', gallery: 'Egyptian Antiquities', inventory: 'AU.016', note: 'Mounted on archival silk.', description: 'A tapestry-woven textile fragment featuring purple status clavi.', provenance: 'Fayum survey, 2013 -> Aurelia Museum, 2014.', conservator: 'Marcus Vell', lastConserved: '2026-03-02' },
];

const SEED_LOANS = [
  { id: 1, artifact_id: 2, borrower: 'National Maritime Museum', contact_email: 'loans@rmg.example', requested_by: 2, status: 'returned', due_date: '2026-06-30', condition_note: 'Stable on return inspection.' },
  { id: 2, artifact_id: 5, borrower: 'Technikmuseum Wien', contact_email: 'registrar@tmw.example', requested_by: 2, status: 'active', due_date: '2026-12-31', condition_note: 'Winding mechanism locked during transit.' },
  { id: 3, artifact_id: 3, borrower: 'Rijksmuseum, Amsterdam', contact_email: 'curatorial@rijks.example', requested_by: 1, status: 'active', due_date: '2027-03-15', condition_note: 'Climate crate monitored at 45% RH.' },
  { id: 4, artifact_id: 15, borrower: 'Deutsches Museum, München', contact_email: 'archive@dm.example', requested_by: 1, status: 'returned', due_date: '2026-11-30', condition_note: 'Meridian ring re-lubricated.' },
];

const SEED_PRIVATE_RECORDS = [
  { id: 101, owner_id: 1, title: 'Curator Vault Appraisal 2026', classification: 'Confidential', content: 'Vault B-12 insurance schedule: $4.2M coverage, climate zone A.' },
  { id: 102, owner_id: 2, title: 'Registrar Transit Manifest #882', classification: 'Internal', content: 'Armored courier pickup scheduled 06:30 Tuesday, south loading bay.' },
  { id: 103, owner_id: 3, title: 'Fellowship Reading Room Pass', classification: 'Member', content: 'Approved access to Map Room folios through December 2026.' },
];

function rowsFromResult(result) {
  if (!result || !result.length) return [];
  const { columns, values } = result[0];
  return values.map((row) => {
    const obj = {};
    columns.forEach((col, i) => { obj[col] = row[i]; });
    return obj;
  });
}

async function initDatabase() {
  if (dbInstance) return dbInstance;
  const SQL = await initSqlJs();
  const db = new SQL.Database();

  db.run(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member',
      name TEXT NOT NULL,
      title TEXT NOT NULL DEFAULT 'Visiting Researcher',
      affiliation TEXT NOT NULL DEFAULT 'Independent',
      since TEXT NOT NULL DEFAULT '2026',
      email TEXT NOT NULL
    );
    CREATE TABLE artifacts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      origin TEXT NOT NULL,
      era TEXT NOT NULL,
      acquired TEXT NOT NULL,
      credit TEXT NOT NULL,
      material TEXT NOT NULL,
      dimensions TEXT NOT NULL,
      condition TEXT NOT NULL,
      gallery TEXT NOT NULL,
      inventory TEXT NOT NULL,
      note TEXT NOT NULL,
      description TEXT NOT NULL,
      provenance TEXT NOT NULL,
      conservator TEXT NOT NULL,
      lastConserved TEXT NOT NULL
    );
    CREATE TABLE loans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      artifact_id INTEGER NOT NULL,
      borrower TEXT NOT NULL,
      contact_email TEXT NOT NULL,
      requested_by INTEGER,
      status TEXT NOT NULL DEFAULT 'pending',
      due_date TEXT NOT NULL,
      condition_note TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT UNIQUE NOT NULL,
      visitor_name TEXT NOT NULL,
      visitor_email TEXT NOT NULL,
      visit_date TEXT NOT NULL,
      time_slot TEXT NOT NULL,
      guests INTEGER NOT NULL DEFAULT 1,
      exhibition TEXT NOT NULL DEFAULT 'General Admission',
      user_id INTEGER,
      created_at TEXT NOT NULL
    );
    CREATE TABLE private_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      classification TEXT NOT NULL,
      content TEXT NOT NULL
    );
    CREATE TABLE wishlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      text TEXT NOT NULL,
      at TEXT NOT NULL,
      by_user INTEGER
    );
  `);

  const insUser = db.prepare('INSERT INTO users (id, username, password, role, name, title, affiliation, since, email) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
  for (const u of SEED_USERS) insUser.run([u.id, u.username, u.password, u.role, u.name, u.title, u.affiliation, u.since, u.email]);
  insUser.free();

  const insArt = db.prepare('INSERT INTO artifacts (id, title, origin, era, acquired, credit, material, dimensions, condition, gallery, inventory, note, description, provenance, conservator, lastConserved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
  for (const a of SEED_ARTIFACTS) insArt.run([a.id, a.title, a.origin, a.era, a.acquired, a.credit, a.material, a.dimensions, a.condition, a.gallery, a.inventory, a.note, a.description, a.provenance, a.conservator, a.lastConserved]);
  insArt.free();

  const insLoan = db.prepare('INSERT INTO loans (id, artifact_id, borrower, contact_email, requested_by, status, due_date, condition_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  for (const l of SEED_LOANS) insLoan.run([l.id, l.artifact_id, l.borrower, l.contact_email, l.requested_by, l.status, l.due_date, l.condition_note]);
  insLoan.free();

  const insRec = db.prepare('INSERT INTO private_records (id, owner_id, title, classification, content) VALUES (?, ?, ?, ?, ?)');
  for (const r of SEED_PRIVATE_RECORDS) insRec.run([r.id, r.owner_id, r.title, r.classification, r.content]);
  insRec.free();

  dbInstance = {
    raw: db,
    queryAll(sql, params) {
      if (params && params.length) {
        const stmt = db.prepare(sql);
        stmt.bind(params);
        const rows = [];
        while (stmt.step()) rows.push(stmt.getAsObject());
        stmt.free();
        return rows;
      }
      return rowsFromResult(db.exec(sql));
    },
    queryOne(sql, params) {
      const rows = this.queryAll(sql, params);
      return rows[0] || null;
    },
    run(sql, params) {
      if (params && params.length) {
        const stmt = db.prepare(sql);
        stmt.run(params);
        stmt.free();
      } else {
        db.run(sql);
      }
    },
  };
  return dbInstance;
}

module.exports = { initDatabase };
