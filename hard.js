// HARD_MODE routes: Level-2, interview-grade vulnerabilities.
// Mounted only when HARD_MODE=true. Localhost-only training lab.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const multer = require('multer');

function mountHard(app, ctx) {
  const { db, express, flag, baseDir, uploadsDir, XSS_RE } = ctx;

  // ---- blind-SQLi target (#12): a hidden service account whose note holds the flag ----
  // Kept separate from admin so the IDOR flag (#6, admin's note) stays intact. ASCII only
  // so boolean char-by-char extraction is clean.
  const svc = db.prepare("SELECT 1 FROM users WHERE username = 'svc.metrics'").get();
  const svcNote = `metrics API token: ${flag(12)}`;
  if (svc) {
    db.prepare("UPDATE users SET private_note = ? WHERE username = 'svc.metrics'").run(svcNote);
  } else {
    db.prepare("INSERT INTO users (username, password, role, bio, private_note) VALUES (?,?,?,?,?)")
      .run('svc.metrics', 'm3tr1cs_' + Math.random().toString(36).slice(2, 10), 'user', 'Automated metrics collector.', svcNote);
  }

  // ---- files the command-injection target can read ----
  fs.writeFileSync(path.join(baseDir, 'cmdi_flag.txt'), flag(13) + '\n');
  fs.mkdirSync(uploadsDir, { recursive: true });

  // ===== #11 Recon: unlinked debug endpoint (find it by fuzzing) =====
  app.get('/api/v2/debug', (req, res) => {
    res.json({ app: 'NULL//VOID', mode: 'hard', build: '2.0.77-hx', uptime: process.uptime(), flag: flag(11) });
  });

  // ===== #12 Blind SQL injection (boolean-based) =====
  // VULN: handle concatenated into SQL; only a boolean is returned (no errors, no data).
  app.get('/api/lookup', (req, res) => {
    const handle = String(req.query.handle || '');
    const q = `SELECT 1 AS x FROM users WHERE username = '${handle}'`; // VULN #12
    try {
      const row = db.prepare(q).get();
      res.json({ handle: handle.slice(0, 40), exists: !!row });
    } catch (e) {
      res.json({ exists: false }); // blind: swallow the error
    }
  });

  // ===== #13 OS command injection =====
  app.get('/tools/net', (req, res, next) => {
    if (!req.query.host) return next(); // show form via view route below
    const host = String(req.query.host);
    const isWin = process.platform === 'win32';
    const cmd = (isWin ? 'ping -n 1 ' : 'ping -c 1 ') + host; // VULN #13: unsanitized host in shell
    exec(cmd, { timeout: 8000, windowsHide: true, cwd: baseDir, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
      res.render('tools', { output: (stdout || '') + (stderr || '') || String(err), host });
    });
  });
  app.get('/tools', (req, res) => res.render('tools', { output: null, host: '' }));

  // ===== #14 SSRF — internal-only metrics service reachable only via the import feature =====
  const internal = http.createServer((q, s) => {
    if ((q.url || '').startsWith('/metrics')) {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end(`nullvoid-internal metrics\nrequests_total 2077\nsecret ${flag(14)}\n`);
    } else { s.writeHead(404); s.end('not found'); }
  });
  internal.on('error', (e) => console.warn('internal metrics server:', e.code));
  internal.listen(9099, '127.0.0.1');
  ctx.internalServer = internal;

  app.get('/import', (req, res) => res.render('import', { body: null, url: '' }));
  app.get('/api/import', async (req, res) => {
    const url = String(req.query.url || '');
    if (!url) return res.render('import', { body: null, url: '' });
    try {
      // VULN #14: fetches any URL the user supplies, including internal ones
      const r = await fetch(url, { signal: AbortSignal.timeout(6000) });
      const body = (await r.text()).slice(0, 4000);
      res.render('import', { body, url });
    } catch (e) {
      res.render('import', { body: `fetch error: ${e.message}`, url });
    }
  });

  // ===== #18 Malicious file upload (stored XSS via SVG/HTML) =====
  const upload = multer({ dest: uploadsDir, limits: { fileSize: 1 << 20 } });
  app.get('/upload', (req, res) => res.render('upload', { saved: null }));
  app.post('/upload', upload.single('file'), (req, res) => {
    if (!req.file) return res.render('upload', { saved: null });
    // VULN #18: keep the attacker-controlled extension; served with its real content-type
    const safe = Date.now() + '_' + path.basename(req.file.originalname).replace(/[^\w.\-]/g, '_');
    fs.renameSync(req.file.path, path.join(uploadsDir, safe));
    res.render('upload', { saved: '/uploads/' + safe });
  });
  // served with correct content-type by extension, so .svg / .html execute when opened
  app.use('/uploads', express.static(uploadsDir));
}

module.exports = { mountHard };
