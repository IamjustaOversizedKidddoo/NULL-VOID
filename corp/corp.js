// ============================================================================
//  NULL//VOID Corp — the "real company" layer.
//  A corporate front with FOUR separate authenticated portals, each its own
//  login form, session cookie and role scope:
//     /employee  staff intranet      cookie nvc_emp
//     /hr        People & Payroll     cookie nvc_hr   (role hr/exec)
//     /clients   customer portal      cookie nvc_cli
//     /console   platform admin       cookie nvc_con
//  Vulnerabilities are embedded INSIDE ordinary features, not at labelled URLs.
//  Phase 1: the Employee portal is fully built with three hidden bugs
//  (UNION SQLi in the staff directory, payroll IDOR, oversharing HR API).
//  The other three portals authenticate and have a landing; their deep
//  features arrive in later phases. Everything here is fixed under SECURE_MODE.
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
  // Weak on purpose — a later phase turns the signing key into a crackable-JWT finding.
  const SECRET = process.env.CORP_SECRET || 'nullvoid-corp-sso-2077';

  seedCorp(db, flag);

  // The file an XXE import can read (#205). Lives under the project; written on boot.
  const classifiedPath = path.join(baseDir, 'corp', 'hr_classified.txt');
  try { fs.writeFileSync(classifiedPath, `NULL//VOID Corp — CLASSIFIED executive compensation memo.\nAccess restricted to the board. Reference token: ${flag(205)}\n`); } catch (e) {}
  const resumeDir = path.join(baseDir, 'uploads');
  try { fs.mkdirSync(resumeDir, { recursive: true }); } catch (e) {}
  const upload = multer({ dest: resumeDir, limits: { fileSize: 1 << 20 } });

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

  // ---- authentication (parameterized here; login-layer bugs come later) ----
  function authenticate(pk, user, pass) {
    user = String(user || ''); pass = String(pass || '');
    if (pk === 'cli') {
      const r = db.prepare('SELECT * FROM corp_customers WHERE username = ? AND password = ?').get(user, pass);
      return r ? { k: 'cli', id: r.id, name: r.org, org: r.org, role: 'customer' } : null;
    }
    if (pk === 'con') {
      const r = db.prepare('SELECT * FROM corp_admins WHERE username = ? AND password = ?').get(user, pass);
      return r ? { k: 'con', id: r.id, name: r.name, role: 'admin' } : null;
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
      const r = authenticate(P.key, who, req.body.password);
      if (!r || r === 'forbidden') {
        const error = r === 'forbidden'
          ? 'Those credentials are valid, but this portal is for HR and managers only.'
          : 'Sign-in failed. Check your credentials and try again.';
        return res.status(401).render(path.posix.join('corp', 'login'), { portal: P, error, who, cu: null });
      }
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
  app.get('/clients', needPortal(PORTAL.cli), (req, res) => {
    render(res, 'portal-stub', { portal: PORTAL.cli, cu: req.cu, stats: [['Open tickets', 3], ['Invoices due', 1], ['Products licensed', 4]],
      soon: ['Support tickets & attachments', 'Invoices & billing', 'License downloads', 'Account & API keys'] });
  });
  app.get('/console', needPortal(PORTAL.con), (req, res) => {
    render(res, 'portal-stub', { portal: PORTAL.con, cu: req.cu, stats: [['Users', db.prepare('SELECT COUNT(*) AS n FROM corp_employees').get().n], ['Services', 2], ['Feature flags', 9]],
      soon: ['User & role management', 'Feature flags & settings', 'Audit log viewer', 'Service tokens & secrets'] });
  });

  console.log('NULL//VOID Corp mounted: /company + 4 portals (/employee /hr /clients /console)' + (SECURE ? ' [SECURE]' : ''));
}

module.exports = { mountCorp };
