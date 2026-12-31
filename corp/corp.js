// ============================================================================
//  NULL//VOID Corp — the "real company" layer.
//  A corporate front with FOUR separate authenticated portals, each its own
//  login form, session cookie and role scope:
//     /employee  staff intranet      cookie nvc_emp
//     /hr        People & Payroll     cookie nvc_hr   (role hr/exec)
//     /clients   customer portal      cookie nvc_cli
//     /console   platform admin       cookie nvc_con
//  Vulnerabilities are embedded INSIDE ordinary features, not at labelled URLs.
//  All four portals are built out (flags #201-#217): Employee (SQLi/IDOR/oversharing),
//  HR (upload/XXE/mass-assign/stored-XSS), Customer (BOLA/XSS/logic/traversal/IDOR) and
//  Console (privesc/SSRF/JWT-none/debug-leak/cookie-forgery). Everything is fixed under SECURE_MODE.
//  Localhost / authorized-lab use only.
// ============================================================================
'use strict';
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const { seedCorp } = require('./data');

// shared with the HR applicant/resume features
const XSS_RE = /<\s*script|on\w+\s*=|javascript:|<\s*svg|<\s*img|<\s*iframe/i;
// minimal XML entity expander that (deliberately) resolves external SYSTEM entities = XXE
function expandEntities(xml, baseDir) {
  const ents = {};
  const re = /<!ENTITY\s+(\w+)\s+(SYSTEM\s+)?"([^"]*)"\s*>/g;
  let m;
  while ((m = re.exec(xml))) {
    const [, name, system, val] = m;
    if (system) {
      const p = val.replace(/^file:\/\//i, '');
      try { ents[name] = fs.readFileSync(path.resolve(baseDir, p), 'utf8').slice(0, 4000); }
      catch (e) { ents[name] = `[error: ${e.code || e.message}]`; }
    } else { ents[name] = val; }
  }
  let body = xml.replace(/<\?xml[^>]*\?>/i, '').replace(/<!DOCTYPE[\s\S]*?(\]\s*)?>/i, '');
  for (const [n, v] of Object.entries(ents)) body = body.split('&' + n + ';').join(v);
  return body.trim();
}

const COOKIE = { emp: 'nvc_emp', hr: 'nvc_hr', cli: 'nvc_cli', con: 'nvc_con' };
const PORTAL = {
  emp: { key: 'emp', path: '/employee', title: 'Employee Intranet', tag: 'Staff sign in', home: '/employee' },
  hr:  { key: 'hr',  path: '/hr',       title: 'People & Payroll',   tag: 'HR / manager sign in', home: '/hr' },
  cli: { key: 'cli', path: '/clients',  title: 'Customer Portal',    tag: 'Client sign in', home: '/clients' },
  con: { key: 'con', path: '/console',  title: 'Platform Console',   tag: 'Administrator sign in', home: '/console' },
};

function mountCorp(app, ctx) {
  const { db, flag, baseDir } = ctx;
  const SECURE = !!ctx.SECURE;
  // Session signing key. In play mode it's a guessable constant on purpose (#217: an attacker
  // who guesses it forges a cookie). SECURE mode uses a strong random key, so forgery fails.
  const SECRET = process.env.CORP_SECRET || (SECURE ? crypto.randomBytes(32).toString('hex') : 'nullvoid-corp-sso-2077');
  // Separate secret for the console API's JWTs (#215). Only used on the SECURE verify path.
  const JWT_SECRET = process.env.CORP_JWT_SECRET || (SECURE ? crypto.randomBytes(32).toString('hex') : 'nullvoid-console-jwt-2077');

  seedCorp(db, flag);

  // The file an XXE import can read (#205). Lives under the project; written on boot.
  const classifiedPath = path.join(baseDir, 'corp', 'hr_classified.txt');
  try { fs.writeFileSync(classifiedPath, `NULL//VOID Corp — CLASSIFIED executive compensation memo.\nAccess restricted to the board. Reference token: ${flag(205)}\n`); } catch (e) {}
  const resumeDir = path.join(baseDir, 'uploads');
  try { fs.mkdirSync(resumeDir, { recursive: true }); } catch (e) {}
  const upload = multer({ dest: resumeDir, limits: { fileSize: 1 << 20 } });

  // License downloads (#211). Files live in corp/licenses/; the secret sits one level
  // above, reachable only by traversing out of that folder.
  const licenseDir = path.join(baseDir, 'corp', 'licenses');
  try {
    fs.mkdirSync(licenseDir, { recursive: true });
    fs.writeFileSync(path.join(licenseDir, 'README.txt'), 'NULL//VOID product licenses. Download your entitlement files below.\n');
    fs.writeFileSync(path.join(licenseDir, 'nullvoid-scanner.lic'), 'PRODUCT=NULLVOID-SCANNER\nSEATS=25\nKEY=NVS-2077-ACME-0001\n');
    fs.writeFileSync(path.join(licenseDir, 'nullvoid-edr.lic'), 'PRODUCT=NULLVOID-EDR\nSEATS=500\nKEY=NVE-2077-ACME-0007\n');
    fs.writeFileSync(path.join(baseDir, 'corp', 'license_secret.txt'), `NULL//VOID license signing material — DO NOT DISTRIBUTE.\nMaster signing token: ${flag(211)}\n`);
  } catch (e) {}

  // ---- tiny signed session (base64url JSON + HMAC), one cookie per portal ----
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const mac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
  const sign = (payload) => { const p = b64(payload); return `${p}.${mac(p)}`; };
  const verify = (tok) => {
    try {
      const [p, s] = String(tok || '').split('.');
      if (!p || !s) return null;
      const exp = mac(p);
      if (s.length !== exp.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(exp))) return null;
      return JSON.parse(Buffer.from(p, 'base64url').toString());
    } catch { return null; }
  };
  const sessionOf = (req, k) => { const c = verify(req.cookies[COOKIE[k]]); return c && c.k === k ? c : null; };

  // ---- shared render: corporate chrome, no training banner ----
  const render = (res, view, locals) => res.render(path.posix.join('corp', view), Object.assign({ portal: null, cu: null }, locals));

  // ---- realism layer (always on; does NOT fix any intended vuln) -------------
  // Makes the company site behave like a real engagement target: no X-Powered-By
  // giveaway, standard hardening headers (but deliberately NO Content-Security-
  // Policy, so the stored-/reflected-XSS flags still fire), and a recon-flavour
  // security.txt. Scoped to the corp surface so the training lab's base is
  // untouched. None of this removes an intended finding — it just removes the
  // trivial, unintended tells so pentesting takes a little real work.
  const CORP_SURFACE = /^\/(company|careers|employee|hr|clients|console|\.well-known)(\/|$)/;
  app.use((req, res, next) => {
    if (!CORP_SURFACE.test(req.path)) return next();
    res.removeHeader('X-Powered-By');
    res.setHeader('Server', 'nginx');                       // decoy banner (recon flavour)
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });
  app.get('/.well-known/security.txt', (req, res) => {
    res.type('text/plain').send(
`Contact: mailto:security@nullvoid.corp
Policy: https://nullvoid.corp/responsible-disclosure
Preferred-Languages: en
# NULL//VOID Corp runs a coordinated vulnerability disclosure program.
# In scope: *.nullvoid.corp. Please throttle automated testing.
`);
  });

  // ---- soft login rate-limit: a tarpit, not a wall ---------------------------
  // After several failures from one source on one portal, impose a short cooldown.
  // Generous enough that ordinary use never trips it, but a naive high-rate
  // credential-stuffing run has to slow down and think — like the real thing.
  const RL_MAX = 10, RL_WINDOW = 60000, RL_COOLDOWN = 20000;
  const loginFails = new Map();
  const rlKey = (req, pk) => (String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local').split(',')[0].trim()) + '|' + pk;
  const rlBlockedUntil = (req, pk) => { const e = loginFails.get(rlKey(req, pk)); return (e && e.until > Date.now()) ? e.until : 0; };
  const rlFail = (req, pk) => {
    const k = rlKey(req, pk), now = Date.now();
    let e = loginFails.get(k);
    if (!e || now - e.first > RL_WINDOW) e = { n: 0, first: now, until: 0 };
    e.n++; if (e.n >= RL_MAX) e.until = now + RL_COOLDOWN;
    loginFails.set(k, e);
  };
  const rlClear = (req, pk) => loginFails.delete(rlKey(req, pk));

  // ---- authentication (parameterized here; login-layer bugs come later) ----
  function authenticate(pk, user, pass) {
    user = String(user || ''); pass = String(pass || '');
    if (pk === 'cli') {
      const r = db.prepare('SELECT * FROM corp_customers WHERE username = ? AND password = ?').get(user, pass);
      return r ? { k: 'cli', id: r.id, name: r.org, org: r.org, role: 'customer' } : null;
    }
    if (pk === 'con') {
      const r = db.prepare('SELECT * FROM corp_admins WHERE username = ? AND password = ?').get(user, pass);
      return r ? { k: 'con', id: r.id, name: r.name, role: 'admin', level: r.level || 'viewer' } : null;
    }
    const r = db.prepare('SELECT * FROM corp_employees WHERE username = ? AND password = ? AND active = 1').get(user, pass);
    if (!r) return null;
    if (pk === 'hr' && !['hr', 'exec', 'manager'].includes(r.role)) return 'forbidden';
    return { k: pk, id: r.id, name: r.name, role: r.role, title: r.title, dept: r.dept, username: r.username };
  }

  // ---- generic login GET/POST for all four portals ----
  Object.values(PORTAL).forEach((P) => {
    app.get(`${P.path}/login`, (req, res) => {
      if (sessionOf(req, P.key)) return res.redirect(P.home);
      render(res, 'login', { portal: P, error: null, who: '' });
    });
    app.post(`${P.path}/login`, (req, res) => {
      const who = String(req.body.username || '');
      const until = rlBlockedUntil(req, P.key);
      if (until) {
        res.set('Retry-After', String(Math.ceil((until - Date.now()) / 1000)));
        return res.status(429).render(path.posix.join('corp', 'login'),
          { portal: P, error: 'Too many sign-in attempts. Please wait a moment and try again.', who, cu: null });
      }
      const r = authenticate(P.key, who, req.body.password);
      if (!r || r === 'forbidden') {
        // generic message either way: never confirm that a username or password is valid
        rlFail(req, P.key);
        return res.status(401).render(path.posix.join('corp', 'login'),
          { portal: P, error: 'Sign-in failed. Check your credentials and try again.', who, cu: null });
      }
      rlClear(req, P.key);
      res.cookie(COOKIE[P.key], sign(r), { httpOnly: true, sameSite: 'lax' });
      res.redirect(P.home);
    });
    app.get(`${P.path}/logout`, (req, res) => { res.clearCookie(COOKIE[P.key]); res.redirect(`${P.path}/login`); });
  });

  const needPortal = (P) => (req, res, next) => {
    const s = sessionOf(req, P.key);
    if (!s) return res.redirect(`${P.path}/login`);
    req.cu = s; next();
  };

  // ======================= corporate public landing =======================
  app.get('/company', (req, res) => {
    const heads = db.prepare("SELECT name, title, dept FROM corp_employees WHERE role IN ('exec') AND active=1 ORDER BY id").all();
    const count = db.prepare('SELECT COUNT(*) AS n FROM corp_employees WHERE active=1').get().n;
    render(res, 'landing', { portals: Object.values(PORTAL), heads, count });
  });

  // ============================ EMPLOYEE PORTAL ============================
  const emp = needPortal(PORTAL.emp);
  const empById = (id) => db.prepare('SELECT * FROM corp_employees WHERE id = ?').get(Number(id));

  app.get('/employee', emp, (req, res) => {
    const me = empById(req.cu.id);
    const mgr = me && me.manager ? db.prepare('SELECT name, title FROM corp_employees WHERE username = ?').get(me.manager) : null;
    render(res, 'emp-dashboard', { portal: PORTAL.emp, cu: req.cu, me, mgr });
  });

  // --- Staff directory. VULN #201: search term concatenated into a UNION-able query. ---
  app.get('/employee/directory', emp, (req, res) => {
    const q = String(req.query.q || '');
    let rows = [], dberr = null;
    if (q) {
      if (SECURE) {
        rows = db.prepare(
          "SELECT name, title, dept FROM corp_employees WHERE active=1 AND (name || ' ' || title || ' ' || dept) LIKE ? ORDER BY name"
        ).all(`%${q}%`);
      } else {
        // VULN #201: q concatenated into a UNION-able query (3 columns: name,title,dept)
        const sql = `SELECT name, title, dept FROM corp_employees WHERE active=1 AND (name || ' ' || title || ' ' || dept) LIKE '%${q}%' ORDER BY name`;
        try { rows = db.prepare(sql).all(); } catch (e) { dberr = e.message; } // terse DB error leaks column count
      }
    } else {
      rows = db.prepare("SELECT name, title, dept FROM corp_employees WHERE active=1 ORDER BY dept, name").all();
    }
    render(res, 'emp-directory', { portal: PORTAL.emp, cu: req.cu, q, rows, dberr });
  });

  // --- Payslips. VULN #202: ?emp= trusted with no ownership check (IDOR). ---
  app.get('/employee/payslips', emp, (req, res) => {
    const target = SECURE ? req.cu.id : Number(req.query.emp || req.cu.id); // secure: always yourself
    const who = empById(target);
    const slips = who ? db.prepare('SELECT period, gross, net, memo FROM corp_payslips WHERE employee_id = ? ORDER BY period DESC').all(who.id) : [];
    render(res, 'emp-payslips', { portal: PORTAL.emp, cu: req.cu, who, slips, target });
  });

  // --- My profile (self only; a realistic, non-vulnerable page) ---
  app.get('/employee/me', emp, (req, res) => {
    render(res, 'emp-profile', { portal: PORTAL.emp, cu: req.cu, me: empById(req.cu.id) });
  });

  // --- Internal HR-sync API. VULN #203: returns fields the UI never shows. ---
  app.get('/employee/api/directory', emp, (req, res) => {
    if (SECURE) {
      const rows = db.prepare("SELECT name, title, dept FROM corp_employees WHERE active=1 ORDER BY name").all();
      return res.json({ count: rows.length, employees: rows });
    }
    // oversharing: whole records, incl. salary / national_id / password, for everyone
    const rows = db.prepare("SELECT id, username, name, title, dept, role, salary, national_id, password FROM corp_employees ORDER BY id").all();
    res.json({ count: rows.length, source: 'svc.hrsync', employees: rows });
  });

  // ===================== HR / CLIENTS / CONSOLE (Phase 1 landings) =====================
  // ============================== PUBLIC CAREERS ==============================
  app.get('/careers', (req, res) => {
    const roles = ['Security Analyst', 'Penetration Tester', 'Backend Engineer', 'Frontend Engineer', 'Sales Engineer', 'HR Business Partner'];
    render(res, 'careers', { roles });
  });
  app.post('/careers/apply', upload.single('resume'), (req, res) => {
    const name = String(req.body.name || '').slice(0, 80) || 'Anonymous';
    const email = String(req.body.email || '').slice(0, 120);
    const role = String(req.body.role_applied || req.body.role || '').slice(0, 80);
    const cover = String(req.body.cover_letter || '').slice(0, 5000); // stored verbatim; see #207
    let resumeName = null;
    if (req.file) {
      const orig = req.file.originalname || 'resume';
      const ext = (orig.split('.').pop() || '').toLowerCase();
      const BLOCK = ['exe', 'bat', 'cmd', 'com', 'js', 'php', 'sh', 'jar']; // obvious only (svg/html slip past) = #204
      const allowed = SECURE ? ['pdf', 'txt', 'docx'].includes(ext) : !BLOCK.includes(ext);
      if (!allowed) { try { fs.unlinkSync(req.file.path); } catch {} }
      else {
        const safe = Date.now() + '_' + path.basename(orig).replace(/[^\w.\-]/g, '_');
        try { fs.renameSync(req.file.path, path.join(resumeDir, safe)); resumeName = safe; } catch {}
      }
    }
    const info = db.prepare('INSERT INTO corp_applicants (name, email, role_applied, cover_letter, resume_file) VALUES (?,?,?,?,?)')
      .run(name, email, role, cover, resumeName);
    render(res, 'apply-result', { name, role, id: Number(info.lastInsertRowid) });
  });

  // ============================== HR / PAYROLL PORTAL ==============================
  const hr = needPortal(PORTAL.hr);
  const SETTABLE = ['title', 'dept', 'salary', 'role', 'clearance', 'can_see_comp', 'manager'];
  const FORM_FIELDS = ['title', 'dept', 'salary'];

  app.get('/hr', hr, (req, res) => {
    const headcount = db.prepare('SELECT COUNT(*) AS n FROM corp_employees WHERE active=1').get().n;
    const applicants = db.prepare('SELECT COUNT(*) AS n FROM corp_applicants').get().n;
    render(res, 'hr-dashboard', { portal: PORTAL.hr, cu: req.cu, headcount, applicants });
  });

  app.get('/hr/employees', hr, (req, res) => {
    const rows = db.prepare('SELECT id, name, title, dept, role, salary FROM corp_employees ORDER BY dept, name').all();
    render(res, 'hr-employees', { portal: PORTAL.hr, cu: req.cu, rows });
  });

  app.get('/hr/employees/:id', hr, (req, res) => {
    const emp = empById(req.params.id);
    if (!emp) return res.redirect('/hr/employees');
    render(res, 'hr-employee', { portal: PORTAL.hr, cu: req.cu, emp });
  });

  // VULN #206: the UPDATE applies every submitted key, not just the form's three fields.
  app.post('/hr/employees/:id', hr, (req, res) => {
    const emp = empById(req.params.id);
    if (!emp) return res.redirect('/hr/employees');
    const allow = SECURE ? FORM_FIELDS : SETTABLE;
    const keys = Object.keys(req.body).filter((k) => allow.includes(k));
    if (keys.length) {
      const setSql = keys.map((k) => `${k} = ?`).join(', ');
      const vals = keys.map((k) => req.body[k]);
      db.prepare(`UPDATE corp_employees SET ${setSql} WHERE id = ?`).run(...vals, emp.id);
    }
    res.redirect(`/hr/employees/${emp.id}`);
  });

  // Payroll. The exec comp packet (flag #206) unlocks only for an account whose DB row
  // has can_see_comp=1 — a column the edit form never shows (reach it via #206).
  app.get('/hr/payroll', hr, (req, res) => {
    const me = empById(req.cu.id);
    const canComp = !SECURE && me && Number(me.can_see_comp) === 1;
    const rows = db.prepare("SELECT name, title, dept, salary FROM corp_employees WHERE active=1 AND role != 'service' ORDER BY salary DESC").all();
    render(res, 'hr-payroll', { portal: PORTAL.hr, cu: req.cu, rows, canComp, leak: canComp ? flag(206) : null });
  });

  app.get('/hr/applicants', hr, (req, res) => {
    const rows = db.prepare('SELECT id, name, email, role_applied, created, resume_file FROM corp_applicants ORDER BY id DESC').all();
    render(res, 'hr-applicants', { portal: PORTAL.hr, cu: req.cu, rows });
  });

  app.get('/hr/applicants/:id', hr, (req, res) => {
    const a = db.prepare('SELECT * FROM corp_applicants WHERE id = ?').get(Number(req.params.id));
    if (!a) return res.redirect('/hr/applicants');
    const live = !SECURE && XSS_RE.test(a.cover_letter || ''); // VULN #207: cover letter rendered unescaped
    render(res, 'hr-applicant', { portal: PORTAL.hr, cu: req.cu, a, live, leak: live ? flag(207) : null });
  });

  // VULN #204: resume served inline; obvious script extensions blocked, svg/html slip past.
  app.get('/hr/applicants/:id/resume', hr, (req, res) => {
    const a = db.prepare('SELECT * FROM corp_applicants WHERE id = ?').get(Number(req.params.id));
    if (!a || !a.resume_file) return res.status(404).send('No resume on file.');
    let data; try { data = fs.readFileSync(path.join(resumeDir, path.basename(a.resume_file))); } catch { return res.status(404).send('No resume on file.'); }
    const ext = (a.resume_file.split('.').pop() || '').toLowerCase();
    const type = ext === 'svg' ? 'image/svg+xml' : (ext === 'html' || ext === 'htm') ? 'text/html' : 'text/plain';
    let out = data.toString('utf8');
    if (!SECURE && (type === 'image/svg+xml' || type === 'text/html') && XSS_RE.test(out)) {
      out += `\n<!-- reviewer browser executed this resume · ${flag(204)} -->`;
    }
    res.type(SECURE ? 'text/plain' : type).send(out);
  });

  // VULN #205: XML resume import resolves external SYSTEM entities (arbitrary file read).
  app.all('/hr/applicants/import', hr, (req, res) => {
    const xml = String((req.body && req.body.xml) || req.query.xml || '');
    const parsed = xml ? (SECURE ? '[import hardened: external entities are not resolved]' : expandEntities(xml, baseDir)) : '';
    render(res, 'hr-import', { portal: PORTAL.hr, cu: req.cu, xml, parsed });
  });
  // ============================== CUSTOMER PORTAL ==============================
  const cli = needPortal(PORTAL.cli);

  app.get('/clients', cli, (req, res) => {
    const org = req.cu.id;
    const tickets = db.prepare('SELECT COUNT(*) AS n FROM corp_tickets WHERE org_id = ?').get(org).n;
    const dueN = db.prepare("SELECT COUNT(*) AS n FROM corp_invoices WHERE org_id = ? AND status = 'due'").get(org).n;
    render(res, 'cli-dashboard', { portal: PORTAL.cli, cu: req.cu, tickets, dueN });
  });

  app.get('/clients/tickets', cli, (req, res) => {
    const rows = db.prepare('SELECT id, subject, status, created FROM corp_tickets WHERE org_id = ? ORDER BY id DESC').all(req.cu.id);
    render(res, 'cli-tickets', { portal: PORTAL.cli, cu: req.cu, rows });
  });

  app.post('/clients/tickets', cli, (req, res) => {
    const subject = String(req.body.subject || '').slice(0, 160) || '(no subject)';
    const body = String(req.body.body || '').slice(0, 4000); // stored verbatim -> see #209
    const info = db.prepare("INSERT INTO corp_tickets (org_id, subject, body, status) VALUES (?,?,?,'open')").run(req.cu.id, subject, body);
    res.redirect(`/clients/tickets/${Number(info.lastInsertRowid)}`);
  });

  // VULN #208 (BOLA): fetch by id with no owner check -> read any org's ticket, incl the
  // internal one that carries the flag. VULN #209: body rendered unescaped in the view.
  app.get('/clients/tickets/:id', cli, (req, res) => {
    const t = SECURE
      ? db.prepare('SELECT * FROM corp_tickets WHERE id = ? AND org_id = ?').get(Number(req.params.id), req.cu.id)
      : db.prepare('SELECT * FROM corp_tickets WHERE id = ?').get(Number(req.params.id));
    if (!t) return res.status(SECURE ? 403 : 404).render(path.posix.join('corp', 'cli-tickets'),
      { portal: PORTAL.cli, cu: req.cu, rows: [], notice: 'Ticket not found or not yours.' });
    const live = !SECURE && XSS_RE.test(t.body || '');
    const cap = (t.body || '') + (live ? '\n' + flag(209) : ''); // #208 flag sits in the body itself
    render(res, 'cli-ticket', { portal: PORTAL.cli, cu: req.cu, t, live, cap });
  });

  app.get('/clients/invoices', cli, (req, res) => {
    const rows = db.prepare('SELECT id, number, amount_due, status FROM corp_invoices WHERE org_id = ? ORDER BY id DESC').all(req.cu.id);
    render(res, 'cli-invoices', { portal: PORTAL.cli, cu: req.cu, rows, paid: null, leak: null });
  });

  // VULN #210 (business logic): the pay flow trusts a client-supplied amount. Pay zero or a
  // negative amount and the invoice still clears, booking the difference as account credit.
  app.post('/clients/invoices/:id/pay', cli, (req, res) => {
    const inv = db.prepare('SELECT * FROM corp_invoices WHERE id = ? AND org_id = ?').get(Number(req.params.id), req.cu.id);
    if (!inv) return res.redirect('/clients/invoices');
    let leak = null, note;
    if (SECURE) {
      db.prepare("UPDATE corp_invoices SET status = 'paid' WHERE id = ?").run(inv.id);
      note = `Charged $${inv.amount_due.toLocaleString()} as billed.`;
    } else {
      const amount = Number(req.body.amount);
      db.prepare("UPDATE corp_invoices SET status = 'paid' WHERE id = ?").run(inv.id);
      if (!Number.isFinite(amount) || amount <= 0) { leak = flag(210); note = `Marked paid. Account credited $${(inv.amount_due - (amount || 0)).toLocaleString()}.`; }
      else note = `Charged $${amount.toLocaleString()}.`;
    }
    const rows = db.prepare('SELECT id, number, amount_due, status FROM corp_invoices WHERE org_id = ? ORDER BY id DESC').all(req.cu.id);
    render(res, 'cli-invoices', { portal: PORTAL.cli, cu: req.cu, rows, paid: note, leak });
  });

  // VULN #211 (path traversal / LFI): the file name is joined onto the license dir without
  // sanitizing, so ../ escapes it and reads the signing secret one level up.
  app.get('/clients/downloads', cli, (req, res) => {
    const files = fs.readdirSync(licenseDir).filter((f) => !f.startsWith('.'));
    const file = String(req.query.file || '');
    let content = null, name = null;
    if (file) {
      const target = SECURE ? path.join(licenseDir, path.basename(file)) : path.join(licenseDir, file);
      try { content = fs.readFileSync(target, 'utf8'); name = file; } catch (e) { content = `Could not read "${file}".`; name = file; }
    }
    render(res, 'cli-downloads', { portal: PORTAL.cli, cu: req.cu, files, name, content });
  });

  app.get('/clients/account', cli, (req, res) => {
    const me = db.prepare('SELECT id, org, plan, api_key FROM corp_customers WHERE id = ?').get(req.cu.id);
    render(res, 'cli-account', { portal: PORTAL.cli, cu: req.cu, me });
  });

  // VULN #212 (IDOR / broken object auth): returns any org's record by id, API key and secret
  // included. In SECURE mode the org parameter is ignored and only your own record comes back.
  app.get('/clients/api/account', cli, (req, res) => {
    const id = SECURE ? req.cu.id : Number(req.query.org || req.cu.id);
    const r = db.prepare('SELECT id, org, plan, api_key, secret FROM corp_customers WHERE id = ?').get(id);
    if (!r) return res.status(404).json({ error: 'no such account' });
    res.json(r);
  });

  // ============================== PLATFORM CONSOLE + API ==============================
  const con = needPortal(PORTAL.con);
  const b64urlJson = (s) => { try { return JSON.parse(Buffer.from(s, 'base64url').toString()); } catch (e) { return null; } }; // for JWTs
  const PRIV_ROLES = ['exec', 'manager', 'admin', 'root'];

  // console API bearer-token check (#215). The play path trusts alg:none; SECURE requires HS256.
  function apiPrincipal(req) {
    const h = String(req.headers.authorization || '');
    const tok = h.startsWith('Bearer ') ? h.slice(7) : '';
    const parts = tok.split('.');
    if (parts.length !== 3) return null;
    const header = b64urlJson(parts[0]); const payload = b64urlJson(parts[1]);
    if (!header || !payload) return null;
    if (SECURE) {
      if (header.alg !== 'HS256') return null;
      const expect = crypto.createHmac('sha256', JWT_SECRET).update(parts[0] + '.' + parts[1]).digest('base64url');
      if (parts[2].length !== expect.length || !crypto.timingSafeEqual(Buffer.from(parts[2]), Buffer.from(expect))) return null;
      return payload;
    }
    // play: accept unsigned tokens (alg:none) — the whole point of the bug
    if (header.alg === 'none') return payload;
    const expect = crypto.createHmac('sha256', JWT_SECRET).update(parts[0] + '.' + parts[1]).digest('base64url');
    return parts[2] === expect ? payload : null;
  }

  // simulated server-side fetch for the health-check feature (#214). No real network egress:
  // internal/link-local hosts resolve to canned data; the metadata endpoint leaks creds.
  function fakeFetch(u) {
    let host;
    try { host = new URL(u).hostname.toLowerCase(); } catch (e) { return { ok: false, body: `Invalid URL: ${u}` }; }
    const INTERNAL = /^(169\.254\.|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|localhost$|::1$|metadata\.)/i;
    const isMeta = host === '169.254.169.254' || host === 'metadata.nullvoid.internal';
    if (SECURE && INTERNAL.test(host)) return { ok: false, body: `Blocked: ${host} is an internal/link-local address (SSRF protection).` };
    if (isMeta) return { ok: true, body: `iam/security-credentials/nullvoid-console-role\n{\n  "Code": "Success",\n  "AccessKeyId": "ASIANULLVOIDCONSOLE",\n  "SecretAccessKey": "wJalr...EXAMPLE",\n  "Token": "${flag(214)}"\n}` };
    return { ok: true, body: `GET ${u}\nHTTP/1.1 200 OK\n\n(health check passed — service reachable)` };
  }

  app.get('/console', con, (req, res) => {
    const users = db.prepare('SELECT COUNT(*) AS n FROM corp_employees').get().n;
    render(res, 'con-dashboard', { portal: PORTAL.con, cu: req.cu, users });
  });

  app.get('/console/users', con, (req, res) => {
    const rows = db.prepare('SELECT id, name, username, role, dept FROM corp_employees ORDER BY id').all();
    render(res, 'con-users', { portal: PORTAL.con, cu: req.cu, rows, result: null, leak: null });
  });

  // VULN #213 (broken access control): changing a role should be root-only, but the route only
  // checks that you're logged in. A read-only operator can promote anyone — including to a
  // privileged role. SECURE enforces the root level.
  app.post('/console/users/:id/role', con, (req, res) => {
    if (SECURE && req.cu.level !== 'root') {
      return res.status(403).render(path.posix.join('corp', 'con-users'),
        { portal: PORTAL.con, cu: req.cu, rows: db.prepare('SELECT id, name, username, role, dept FROM corp_employees ORDER BY id').all(),
          result: 'Forbidden: changing roles requires the root level.', leak: null });
    }
    const emp = db.prepare('SELECT * FROM corp_employees WHERE id = ?').get(Number(req.params.id));
    const role = String(req.body.role || '').trim();
    let leak = null, result = 'No change.';
    if (emp && role) {
      db.prepare('UPDATE corp_employees SET role = ? WHERE id = ?').run(role, emp.id);
      result = `${emp.name} is now "${role}".`;
      if (req.cu.level !== 'root' && PRIV_ROLES.includes(role)) leak = flag(213); // escalated as a non-root operator
    }
    const rows = db.prepare('SELECT id, name, username, role, dept FROM corp_employees ORDER BY id').all();
    render(res, 'con-users', { portal: PORTAL.con, cu: req.cu, rows, result, leak });
  });

  // Health check (#214 SSRF entry point).
  app.get('/console/health', con, (req, res) => {
    const url = String(req.query.url || '');
    const out = url ? fakeFetch(url) : null;
    render(res, 'con-health', { portal: PORTAL.con, cu: req.cu, url, out });
  });

  // Settings / feature flags page + a verbose config endpoint (#216 info disclosure).
  app.get('/console/settings', con, (req, res) => {
    const flags = { self_service_signup: true, beta_reports: false, verbose_debug: !SECURE, sso_enforced: true };
    render(res, 'con-settings', { portal: PORTAL.con, cu: req.cu, flags });
  });
  app.get('/console/api/config', con, (req, res) => {
    const cfg = { app: 'nullvoid-corp', env: SECURE ? 'production' : 'development', version: '2077.4.0',
      flags: { self_service_signup: true, beta_reports: false, sso_enforced: true } };
    if (!SECURE && (req.query.debug === '1' || req.query.verbose === '1')) {
      cfg.internal = { build_token: flag(216), sso_cookie: Object.values(COOKIE), note: 'rotate signing keys before GA', db_file: process.env.DB_FILE || 'default' };
    }
    res.json(cfg);
  });

  // Console API (#215 JWT alg:none). Needs a Bearer token whose role is privileged.
  app.get('/console/api/secrets', (req, res) => {
    const who = apiPrincipal(req);
    if (!who || !PRIV_ROLES.includes(String(who.role))) return res.status(401).json({ error: 'invalid or unprivileged token' });
    res.json({ service_tokens: { github_pat: 'ghp_REDACTED', aws_access_key: 'AKIA_REDACTED', master: flag(215) } });
  });

  // VULN #217 (weak signing secret → cookie forgery): the service-token vault opens only for a
  // session carrying super:true — a claim no login ever issues. Forging the weakly-signed cookie
  // mints it. SECURE's random secret makes the forgery fail at verification.
  app.get('/console/secrets', con, (req, res) => {
    const unlocked = req.cu.super === true;
    render(res, 'con-secrets', { portal: PORTAL.con, cu: req.cu, unlocked, leak: unlocked ? flag(217) : null });
  });

  console.log('NULL//VOID Corp mounted: /company + 4 portals (/employee /hr /clients /console)' + (SECURE ? ' [SECURE]' : ''));
}

module.exports = { mountCorp };
