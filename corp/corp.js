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
const { seedCorp } = require('./data');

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
  app.get('/hr', needPortal(PORTAL.hr), (req, res) => {
    const headcount = db.prepare('SELECT COUNT(*) AS n FROM corp_employees WHERE active=1').get().n;
    const pending = db.prepare("SELECT COUNT(*) AS n FROM corp_employees WHERE role='employee'").get().n;
    render(res, 'portal-stub', { portal: PORTAL.hr, cu: req.cu, stats: [['Active headcount', headcount], ['Direct reports to review', pending], ['Open requisitions', 7]],
      soon: ['Employee records & salary bands', 'Applicant tracking + resume intake', 'Payroll runs & CSV export', 'PTO / expense approvals'] });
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
