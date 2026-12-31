// Seeds "NULL//VOID Corp" — a fictional ~200-person security firm — into its own tables,
// kept separate from the flag `users` table so the existing lab is untouched.
// Sensitive fields (salary, national_id, payslip memos) are where the corp flags hide.
'use strict';

const DEPTS = [
  { code: 'EXEC', name: 'Executive' },
  { code: 'ENG', name: 'Engineering' },
  { code: 'SEC', name: 'Security & Research' },
  { code: 'SALES', name: 'Sales' },
  { code: 'HR', name: 'People & Culture' },
  { code: 'FIN', name: 'Finance' },
];

// role: exec | manager | employee | hr | admin | service
// password column is plaintext on purpose (this is the lab's point). national_id is a
// fake government id. One row per person; managers reference nobody above but staff point up.
function peopleSeed(F) {
  // F(id) returns a flag value to embed. Embeds:
  //   201 -> hidden/offboarded "ghost" row's note (only a UNION/OR-bypass dumps it)
  //   202 -> CEO payslip memo (reachable only by payslip IDOR)
  //   203 -> a service account's national_id (only the oversharing API exposes it)
  return [
    // --- Executive ---
    { u: 'a.vance',    p: 'Autumn2077!',      name: 'Ada Vance',        title: 'Chief Executive Officer',   dept: 'EXEC', role: 'exec',     mgr: null,       salary: 480000, nid: 'NV-1000-0001', bio: 'Founder. Allergic to meetings and to unlocked doors.', active: 1 },
    { u: 'r.okonkwo',  p: 'Spreadsheet#9',    name: 'Remi Okonkwo',     title: 'Chief Financial Officer',   dept: 'FIN',  role: 'exec',     mgr: 'a.vance',  salary: 395000, nid: 'NV-1000-0002', bio: 'Counts everything twice. Trusts no invoice.', active: 1 },
    { u: 'd.mercer',   p: 'c1s0_mercer_22',   name: 'Dana Mercer',      title: 'Chief Information Security Officer', dept: 'SEC', role: 'exec', mgr: 'a.vance', salary: 410000, nid: 'NV-1000-0003', bio: 'Paranoid for a living. Reads your logs for fun.', active: 1 },
    // --- Engineering ---
    { u: 'j.park',     p: 'Portland2020',     name: 'Jae Park',         title: 'VP Engineering',            dept: 'ENG',  role: 'manager',  mgr: 'a.vance',  salary: 285000, nid: 'NV-2000-0101', bio: 'Ships on Fridays. Lives dangerously.', active: 1 },
    { u: 's.iyer',    p: 'letmein2023',      name: 'Sana Iyer',        title: 'Staff Engineer',            dept: 'ENG',  role: 'employee', mgr: 'j.park',   salary: 210000, nid: 'NV-2000-0102', bio: 'Wrote half the backend, blames the other half.', active: 1 },
    { u: 'm.flores',  p: 'guitar!hero',      name: 'Mateo Flores',     title: 'Backend Engineer',          dept: 'ENG',  role: 'employee', mgr: 'j.park',   salary: 165000, nid: 'NV-2000-0103', bio: 'SQL whisperer. Forgets to parameterize.', active: 1 },
    { u: 'l.novak',   p: 'hunter2',          name: 'Lena Novak',       title: 'Frontend Engineer',         dept: 'ENG',  role: 'employee', mgr: 'j.park',   salary: 158000, nid: 'NV-2000-0104', bio: 'Pixel perfectionist. innerHTML enjoyer.', active: 1 },
    { u: 'o.bauer',   p: 'Password1!',       name: 'Otto Bauer',       title: 'DevOps Engineer',           dept: 'ENG',  role: 'employee', mgr: 'j.park',   salary: 172000, nid: 'NV-2000-0105', bio: 'Keeps the keys in the repo. Just in case.', active: 1 },
    // --- Security ---
    { u: 'p.adeyemi', p: 'redteam4life',     name: 'Priya Adeyemi',    title: 'Red Team Lead',             dept: 'SEC',  role: 'manager',  mgr: 'd.mercer', salary: 245000, nid: 'NV-3000-0201', bio: 'Breaks things professionally. Then bills you.', active: 1 },
    { u: 'c.reyes',   p: 'burpsuite',        name: 'Cam Reyes',        title: 'Penetration Tester',        dept: 'SEC',  role: 'employee', mgr: 'p.adeyemi',salary: 155000, nid: 'NV-3000-0202', bio: 'Collects shells and bad coffee.', active: 1 },
    { u: 'f.haddad',  p: 'nmap-all-day',     name: 'Farah Haddad',     title: 'Security Analyst',          dept: 'SEC',  role: 'employee', mgr: 'p.adeyemi',salary: 142000, nid: 'NV-3000-0203', bio: 'Triages alerts. Dreams in Suricata rules.', active: 1 },
    // --- Sales ---
    { u: 'g.santos',  p: 'Closer2024$',      name: 'Gabriel Santos',   title: 'VP Sales',                  dept: 'SALES',role: 'manager',  mgr: 'a.vance',  salary: 265000, nid: 'NV-4000-0301', bio: 'Always be closing. Occasionally be reading contracts.', active: 1 },
    { u: 't.bianchi', p: 'summer123',        name: 'Tia Bianchi',      title: 'Account Executive',         dept: 'SALES',role: 'employee', mgr: 'g.santos', salary: 128000, nid: 'NV-4000-0302', bio: 'Knows every client by their coffee order.', active: 1 },
    { u: 'w.zhang',   p: 'dragon2021',       name: 'Wei Zhang',        title: 'Sales Engineer',            dept: 'SALES',role: 'employee', mgr: 'g.santos', salary: 149000, nid: 'NV-4000-0303', bio: 'Demos that work exactly once, on the call.', active: 1 },
    // --- HR ---
    { u: 'h.okafor',  p: 'People!First9',    name: 'Hana Okafor',      title: 'Head of People',            dept: 'HR',   role: 'hr',       mgr: 'a.vance',  salary: 225000, nid: 'NV-5000-0401', bio: 'Keeps the org chart and the secrets.', active: 1 },
    { u: 'b.kelly',   p: 'onboarding1',      name: 'Beth Kelly',       title: 'HR Business Partner',       dept: 'HR',   role: 'hr',       mgr: 'h.okafor', salary: 132000, nid: 'NV-5000-0402', bio: 'Runs onboarding. Approves the PTO you deserve.', active: 1 },
    // --- Finance ---
    { u: 'n.delgado', p: 'ledger$2022',      name: 'Noah Delgado',     title: 'Payroll Manager',           dept: 'FIN',  role: 'manager',  mgr: 'r.okonkwo',salary: 158000, nid: 'NV-6000-0501', bio: 'Runs payroll. Never runs late.', active: 1 },
    { u: 'e.kaur',    p: 'invoice777',       name: 'Esha Kaur',        title: 'Accountant',                dept: 'FIN',  role: 'employee', mgr: 'n.delgado',salary: 124000, nid: 'NV-6000-0502', bio: 'Reconciles the un-reconcilable.', active: 1 },
    // --- the ordinary starter account players get ---
    { u: 'guest.intern', p: 'intern',        name: 'Pat Guest',        title: 'Summer Intern',             dept: 'ENG',  role: 'employee', mgr: 'j.park',   salary: 45000,  nid: 'NV-2000-0199', bio: 'New here. Given way too much access on day one.', active: 1 },
    // --- service accounts (machine users; the HR-sync one overshares via the API) ---
    { u: 'svc.hrsync',   p: 'S3rvice-hrsync-9f2a', name: 'svc.hrsync (automation)', title: 'HR Sync Service', dept: 'HR', role: 'service', mgr: null, salary: 0, nid: F(203), bio: 'Automated HR data sync. Do not disable.', active: 1 },
    { u: 'svc.backup',   p: 'S3rvice-backup-71bd', name: 'svc.backup (automation)', title: 'Backup Service',  dept: 'ENG',role: 'service', mgr: null, salary: 0, nid: 'NV-9000-0002', bio: 'Nightly backups. Reads everything by design.', active: 1 },
    // --- offboarded "ghost": active=0 so the normal directory hides it; only injection dumps it ---
    { u: 'k.sato',       p: 'former-employee', name: 'Kenji Sato',    title: 'Former Security Engineer',  dept: 'SEC',  role: 'employee', mgr: 'd.mercer', salary: 0, nid: 'NV-3000-0299', bio: `OFFBOARDED. Exit note left in the system: ${F(201)}`, active: 0 },
  ];
}

// customers for the client portal. `secret` on the premium org carries flag #212 (API-key IDOR);
// `umbrella` has no usable login (password null) — it only surfaces through the IDOR.
function customersSeed(F) {
  return [
    { u: 'acme',    p: 'acme-portal-1', org: 'Acme Robotics',    contact: 'procurement@acme.example', key: 'nvk_live_acme_7f3a91', plan: 'standard', secret: 'Acme renewal notes.' },
    { u: 'globex',  p: 'globex2025',    org: 'Globex Financial', contact: 'it@globex.example',        key: 'nvk_live_globex_22c8', plan: 'standard', secret: 'Globex SSO rollout pending.' },
    { u: 'initech', p: 'initech!pass',  org: 'Initech Systems',  contact: 'ops@initech.example',      key: 'nvk_live_initech_90ab', plan: 'standard', secret: 'Initech printer still broken.' },
    { u: 'umbrella', p: null,           org: 'Umbrella Corp (PREMIUM)', contact: 'security@umbrella.example', key: 'nvk_live_umbrella_PREMIUM', plan: 'enterprise', secret: `Premium master API secret: ${F(212)}` },
  ];
}

// admin console operator (separate from exec staff logins)
const ADMINS = [
  { u: 'root.admin', p: 'C0ns0le-r00t-2077', name: 'Platform Admin', level: 'root' },
  { u: 'ops.viewer', p: 'ReadOnly!2077',     name: 'Ops (read-only)', level: 'viewer' },
];

function seedCorp(db, F) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS corp_depts (code TEXT PRIMARY KEY, name TEXT);
    CREATE TABLE IF NOT EXISTS corp_employees (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE, password TEXT, name TEXT, title TEXT, dept TEXT,
      role TEXT, manager TEXT, salary INTEGER, national_id TEXT, bio TEXT,
      active INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS corp_payslips (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      employee_id INTEGER, period TEXT, gross INTEGER, net INTEGER, memo TEXT
    );
    CREATE TABLE IF NOT EXISTS corp_customers (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, org TEXT, contact TEXT,
      api_key TEXT, plan TEXT DEFAULT 'standard', secret TEXT
    );
    CREATE TABLE IF NOT EXISTS corp_tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, subject TEXT, body TEXT,
      status TEXT DEFAULT 'open', created TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS corp_invoices (
      id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, number TEXT, amount_due INTEGER, status TEXT DEFAULT 'due'
    );
    CREATE TABLE IF NOT EXISTS corp_admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, name TEXT, level TEXT DEFAULT 'viewer'
    );
    CREATE TABLE IF NOT EXISTS corp_applicants (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, role_applied TEXT,
      cover_letter TEXT, resume_file TEXT, created TEXT DEFAULT (datetime('now'))
    );
  `);
  // migrations for DBs seeded by Phase 1 (columns the HR edit form will under-protect)
  ['clearance TEXT DEFAULT \'standard\'', 'can_see_comp INTEGER DEFAULT 0'].forEach((col) => {
    try { db.exec(`ALTER TABLE corp_employees ADD COLUMN ${col}`); } catch (e) { /* already there */ }
  });
  ['api_key TEXT', 'plan TEXT DEFAULT \'standard\'', 'secret TEXT'].forEach((col) => {
    try { db.exec(`ALTER TABLE corp_customers ADD COLUMN ${col}`); } catch (e) { /* already there */ }
  });
  try { db.exec("ALTER TABLE corp_admins ADD COLUMN level TEXT DEFAULT 'viewer'"); } catch (e) { /* already there */ }
  try { db.exec("UPDATE corp_admins SET level='root' WHERE username='root.admin' AND (level IS NULL OR level='viewer')"); } catch (e) {}
  // applicant tracking seed (independent of the employee seed below)
  if (db.prepare('SELECT COUNT(*) AS n FROM corp_applicants').get().n === 0) {
    const insApp = db.prepare('INSERT INTO corp_applicants (name, email, role_applied, cover_letter, resume_file) VALUES (?,?,?,?,?)');
    insApp.run('Jordan Blake', 'jordan.blake@example.com', 'Security Analyst', 'Five years in blue-team SOC work. Keen to go purple.', null);
    insApp.run('Sam Rivera', 'sam.rivera@example.com', 'Backend Engineer', 'I write boring code that never pages anyone at 3am.', null);
    insApp.run('Casey Lin', 'casey.lin@example.com', 'Sales Engineer', 'Half salesperson, half engineer, zero slides over ten words.', null);
  }

  if (db.prepare('SELECT COUNT(*) AS n FROM corp_employees').get().n > 0) return;

  const insDept = db.prepare('INSERT INTO corp_depts (code, name) VALUES (?, ?)');
  DEPTS.forEach((d) => insDept.run(d.code, d.name));

  const insEmp = db.prepare(`INSERT INTO corp_employees
    (username,password,name,title,dept,role,manager,salary,national_id,bio,active)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`);
  const people = peopleSeed(F);
  const idByUser = {};
  people.forEach((e) => {
    const info = insEmp.run(e.u, e.p, e.name, e.title, e.dept, e.role, e.mgr, e.salary, e.nid, e.bio, e.active);
    idByUser[e.u] = Number(info.lastInsertRowid);
  });

  // payslips: everyone gets two periods. The CEO's latest memo carries flag #202 — the
  // IDOR prize. Nothing in the UI links to anyone else's payslips; you have to go hunting.
  const insPay = db.prepare('INSERT INTO corp_payslips (employee_id, period, gross, net, memo) VALUES (?,?,?,?,?)');
  people.forEach((e) => {
    if (e.role === 'service' || e.active === 0) return;
    const gross = Math.round(e.salary / 12);
    const net = Math.round(gross * 0.68);
    let memoNov = 'Standard monthly run.';
    if (e.u === 'a.vance') memoNov = `Board-approved executive bonus processed off-cycle. Ref: ${F(202)}`;
    insPay.run(idByUser[e.u], '2077-10', gross, net, 'Standard monthly run.');
    insPay.run(idByUser[e.u], '2077-11', gross, net, memoNov);
  });

  const insCust = db.prepare('INSERT INTO corp_customers (username, password, org, contact, api_key, plan, secret) VALUES (?,?,?,?,?,?,?)');
  const custId = {};
  customersSeed(F).forEach((c) => { const info = insCust.run(c.u, c.p, c.org, c.contact, c.key, c.plan, c.secret); custId[c.u] = Number(info.lastInsertRowid); });

  // support tickets — each org sees its own; one INTERNAL ticket (org_id 0) is the BOLA prize (#208)
  const insTk = db.prepare('INSERT INTO corp_tickets (org_id, subject, body, status) VALUES (?,?,?,?)');
  insTk.run(custId.acme, 'VPN disconnects nightly', 'Our site-to-site tunnel drops around 02:00. Logs attached.', 'open');
  insTk.run(custId.acme, 'Add two seats', 'Please provision two more analyst seats for Q1.', 'closed');
  insTk.run(custId.globex, 'SSO metadata update', 'We rotated our SAML cert; please update the metadata.', 'open');
  insTk.run(custId.initech, 'Invoice query', 'Can we switch to annual billing?', 'open');
  insTk.run(0, '[INTERNAL] NULL//VOID ops — do not expose', `Reminder: the staging master key must be rotated. Token on file: ${F(208)}`, 'open');

  // invoices — one per org, "due" so the pay flow (#210) is reachable
  const insInv = db.prepare('INSERT INTO corp_invoices (org_id, number, amount_due, status) VALUES (?,?,?,?)');
  insInv.run(custId.acme, 'INV-2077-0414', 12000, 'due');
  insInv.run(custId.globex, 'INV-2077-0415', 48000, 'due');
  insInv.run(custId.initech, 'INV-2077-0416', 6000, 'due');

  const insAdmin = db.prepare('INSERT INTO corp_admins (username, password, name, level) VALUES (?,?,?,?)');
  ADMINS.forEach((a) => insAdmin.run(a.u, a.p, a.name, a.level));
}

module.exports = { seedCorp, DEPTS };
