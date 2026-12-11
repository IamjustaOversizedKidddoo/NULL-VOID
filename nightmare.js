// ============================================================================
//  NULL//VOID — NIGHTMARE engine
//  One mode to rule them all. Every flag here is a MULTI-STEP chain:
//    1. recon/decode a hint   (GET /vault?id=N  -> base64 brief)
//    2. exploit the (hardened) vuln -> you receive a SHARD, never the flag
//    3. proof-of-work: brute `proof` so sha256(shard:proof) starts with "0000"
//    4. redeem at the vault: POST /vault {id, shard, proof} -> sealed flag
//    5. decode locally: flag = XOR(base64decode(sealed), sha256(shard))
//  The real NEON{...} value never appears in any response except XOR-sealed.
//  Localhost-only training lab. Flags #1-2 (easy) live in server.js, untouched.
// ============================================================================
const crypto = require('crypto');
const http = require('http');
const path = require('path');
const fs = require('fs');
const { poemFor } = require('./poems');

const SECRET = process.env.NM_SECRET || 'the_future_is_unwritten_2077';
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const shardFor = (id) => sha(`shard:${id}:${SECRET}`).slice(0, 24);
const POW_PREFIX = '0000'; // ~16 bits of work: a few thousand tries, trivial to script, impossible by hand

// XOR-seal a flag with sha256(shard) so the plaintext flag is never sent raw
function seal(id, flagVal) {
  const key = crypto.createHash('sha256').update(shardFor(id)).digest();
  const b = Buffer.from(flagVal, 'utf8');
  const o = Buffer.alloc(b.length);
  for (let i = 0; i < b.length; i++) o[i] = b[i] ^ key[i % key.length];
  return o.toString('base64');
}
const powOK = (shard, proof) => proof && sha(`${shard}:${proof}`).startsWith(POW_PREFIX);

// Per-flag recon briefs (returned base64-encoded by the vault — decoding is step 1).
const BRIEFS = {
  11: 'RECON: a debug API exists at /api/v2/debug but is disabled in prod — it only answers to requests carrying the header  X-Debug-Token: nightmare . Send that header to read shard11.',
  12: 'BLIND SQLi: POST /api/lookup (param `handle`). A WAF blocks spaces and the words SELECT/UNION/OR unless you evade them (/**/ , %0b, mixED cAsE). The boolean oracle leaks the note on user `svc.metrics`, which now CONTAINS shard12 — extract it char-by-char.',
  13: 'CMD INJECTION: GET /tools/net?host=  runs ping. ; | and backticks are stripped, but & still chains on Windows cmd.exe. The flag file is gone; read env var NM13 instead:  host=127.0.0.1 & echo %NM13%  prints shard13.',
  14: 'SSRF: GET /api/import?url=  but only http(s) to port 9099 is allowed and the literals 127.0.0.1 / localhost are blocked. Use the IPv6 loopback instead:  http://[::1]:9099/shard  returns shard14.',
  18: 'UPLOAD: POST /upload (multipart `file`). .svg/.html/.xml extensions are rejected and <script> is scanned for. Bypass with a DOUBLE extension (evil.svg.jpg) carrying an <svg onload=...> payload (no <script> tag). Then GET its /uploads/ URL — served as HTML it reveals shard18.',
};

function mountNightmare(app, ctx) {
  const { db, flag, baseDir, uploadsDir } = ctx;
  const FLAG_IDS = ctx.flagIds; // Set of valid ids
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const multer = require('multer');

  // ---- store shard12 inside svc.metrics' note so blind SQLi exfiltrates it ----
  try {
    const svc = db.prepare("SELECT 1 FROM users WHERE username = 'svc.metrics'").get();
    const note = `metrics token sh4rd: ${shardFor(12)}`;
    if (svc) db.prepare("UPDATE users SET private_note = ? WHERE username = 'svc.metrics'").run(note);
    else db.prepare("INSERT INTO users (username, password, role, bio, private_note) VALUES (?,?,?,?,?)")
      .run('svc.metrics', 'm3tr1cs_' + crypto.randomBytes(4).toString('hex'), 'user', 'Automated metrics collector.', note);
  } catch (e) { console.warn('nm seed svc.metrics:', e.message); }

  // ---- shard13 lives in a process env var (read via cmd injection) ----
  process.env.NM13 = shardFor(13);

  // =========================================================================
  // THE VAULT — recon hints (no shard) + redeem (shard + PoW) -> sealed flag
  // =========================================================================
  app.all('/vault', (req, res) => {
    const id = Number((req.body && req.body.id) || req.query.id || 0);
    const shard = String((req.body && req.body.shard) || req.query.shard || '');
    const proof = String((req.body && req.body.proof) || req.query.proof || '');
    if (!id || !FLAG_IDS.has(id)) return res.json({ error: 'unknown vault id' });
    if (!shard) {
      return res.json({
        id,
        brief_b64: Buffer.from(BRIEFS[id] || 'No brief for this id yet — it may still be a one-step base flag (#2,#3).').toString('base64'),
        protocol: [
          '1. base64 -d the brief_b64 to learn the entry point',
          '2. exploit it to obtain a 24-hex shard (NOT the flag)',
          `3. brute proof so sha256("<shard>:<proof>") starts with "${POW_PREFIX}"`,
          '4. re-request: POST /vault id=<id> shard=<shard> proof=<proof>',
          '5. flag = XOR( base64 -d sealed_b64 , sha256(shard-ascii) )',
        ],
      });
    }
    if (shard !== shardFor(id)) return res.json({ error: 'bad shard — you exploited the wrong thing, or mis-copied it' });
    if (!powOK(shard, proof)) return res.json({ error: `missing/invalid proof-of-work: need sha256("${shard}:<proof>") to start with "${POW_PREFIX}"` });
    return res.json({ id, poem: poemFor(id), sealed_b64: seal(id, flag(id)), decode: 'flag = XOR(base64decode(sealed_b64), sha256(shard_ascii_bytes))' });
  });

  // =========================================================================
  // #11 Recon — debug API hidden behind a header-leaked path + a token header
  // =========================================================================
  app.get('/api/v2/debug', (req, res) => {
    if (String(req.headers['x-debug-token'] || '') !== 'nightmare') {
      return res.status(403).json({ error: 'debug disabled in prod; a valid X-Debug-Token is required' });
    }
    res.json({ app: 'NULL//VOID', mode: 'nightmare', build: '3.0.0-nm', shard11: shardFor(11) });
  });

  // =========================================================================
  // #12 Blind SQLi behind a tiny WAF (spaces + SELECT/UNION/OR blocked)
  // =========================================================================
  const waf = (s) => /\s/.test(s) || /\b(select|union|or)\b/i.test(s); // crude on purpose; bypass with /**/ and case
  app.all('/api/lookup', (req, res) => {
    const handle = String((req.body && req.body.handle) || req.query.handle || '');
    if (waf(handle)) return res.json({ exists: false, waf: 'blocked: spaces and SELECT/UNION/OR are filtered' });
    const q = `SELECT 1 AS x FROM users WHERE username = '${handle}'`; // VULN #12 (still injectable with evasion)
    try { const row = db.prepare(q).get(); res.json({ handle: handle.slice(0, 40), exists: !!row }); }
    catch (e) { res.json({ exists: false }); }
  });

  // =========================================================================
  // #13 OS command injection — ; | & stripped; newline (%0a) still chains on cmd.exe
  // =========================================================================
  const { exec } = require('child_process');
  app.get('/tools', (req, res) => res.render('tools', { output: null, host: '' }));
  app.get('/tools/net', (req, res, next) => {
    if (!req.query.host) return next();
    let host = String(req.query.host).replace(/[;|`]/g, ''); // strip ; | backtick (Windows & still chains)
    const isWin = process.platform === 'win32';
    const cmd = (isWin ? 'ping -n 1 ' : 'ping -c 1 ') + host; // VULN #13: newline still injects
    exec(cmd, { timeout: 8000, windowsHide: true, cwd: baseDir, maxBuffer: 1 << 20, shell: true }, (err, stdout, stderr) => {
      res.render('tools', { output: (stdout || '') + (stderr || '') || String(err), host });
    });
  });

  // =========================================================================
  // #14 SSRF — only port 9099; literal 127.0.0.1/localhost blocked (bypass needed)
  // =========================================================================
  const internal = http.createServer((q, s) => {
    if ((q.url || '').startsWith('/shard')) { s.writeHead(200, { 'content-type': 'text/plain' }); return s.end(`internal metrics\nshard14 ${shardFor(14)}\n`); }
    s.writeHead(404); s.end('not found');
  });
  internal.on('error', (e) => console.warn('nm internal 9099:', e.code));
  internal.listen(9099, '::1'); // IPv6 loopback only; blocked-literal bypass is http://[::1]:9099
  ctx.internalServer = internal;

  app.get('/import', (req, res) => res.render('import', { body: null, url: '' }));
  app.get('/api/import', async (req, res) => {
    const url = String(req.query.url || '');
    if (!url) return res.render('import', { body: null, url: '' });
    let u; try { u = new URL(url); } catch { return res.render('import', { body: 'bad url', url }); }
    if (!/^https?:$/.test(u.protocol)) return res.render('import', { body: 'blocked: only http(s)', url });
    if (/^(127\.0\.0\.1|localhost)$/i.test(u.hostname)) return res.render('import', { body: 'blocked: loopback literal filtered (try another representation)', url });
    if (u.port !== '9099') return res.render('import', { body: 'blocked: only port 9099 is reachable', url });
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(6000) }); // VULN #14: decimal IP / 0.0.0.0 / [::1] bypass the string filter
      res.render('import', { body: (await r.text()).slice(0, 4000), url });
    } catch (e) { res.render('import', { body: `fetch error: ${e.message}`, url }); }
  });

  // =========================================================================
  // #18 Malicious upload — .svg/.html rejected + content scanned; needs double bypass
  // =========================================================================
  const upload = multer({ dest: uploadsDir, limits: { fileSize: 1 << 20 } });
  app.get('/upload', (req, res) => res.render('upload', { saved: null }));
  app.post('/upload', upload.single('file'), (req, res) => {
    if (!req.file) return res.render('upload', { saved: null });
    const name = req.file.originalname || 'f';
    const content = (() => { try { return fs.readFileSync(req.file.path, 'utf8'); } catch { return ''; } })();
    // check 1: extension blocklist (bypass with a double extension like x.svg.sVg or x.sVg)
    const extBad = /\.(svg|html?|xml)$/i.test(name);
    // check 2: scans only for a <script> tag (bypass: an <svg onload=...> payload has no <script>)
    const contentBad = /<\s*script\b/i.test(content);
    if (extBad || contentBad) { try { fs.unlinkSync(req.file.path); } catch {} return res.render('upload', { saved: 'REJECTED: extension or content blocked' }); }
    const safe = Date.now() + '_' + path.basename(name).replace(/[^\w.\-]/g, '_');
    fs.renameSync(req.file.path, path.join(uploadsDir, safe));
    res.render('upload', { saved: '/uploads/' + safe });
  });
  // serve uploads; if the stored file actually carries a live XSS handler, the page reveals shard18
  app.get('/uploads/:name', (req, res) => {
    const f = path.join(uploadsDir, path.basename(req.params.name));
    let data; try { data = fs.readFileSync(f, 'utf8'); } catch { return res.status(404).send('not found'); }
    const executes = /<\s*script\b|\bon[a-z]+\s*=/i.test(data) || /<\s*svg|<\s*img|<\s*iframe/i.test(data);
    const type = /\.svg/i.test(req.params.name) ? 'image/svg+xml' : 'text/html';
    res.type(type).send(data + (executes ? `\n<!-- payload executes · shard18 ${shardFor(18)} -->` : ''));
  });

  // =========================================================================
  //  BATCH 2 — base-route flags (#5,#6,#7,#9) + auth (#15,#16,#36)
  //  Mounted EARLY (see server.js) so these override the one-step base/extra routes.
  // =========================================================================
  const requireLogin = ctx.requireLogin;

  // ---- seed shard holders ----
  try { db.prepare('UPDATE users SET private_note = ? WHERE id = 1').run(`root diary :: shard6 ${shardFor(6)}`); } catch (e) { console.warn('nm seed #6:', e.message); }
  try { fs.writeFileSync(path.join(baseDir, 'nm_shard7.txt'), shardFor(7) + '\n'); } catch (e) { console.warn('nm seed #7:', e.message); }

  Object.assign(BRIEFS, {
    5:  'STORED XSS: POST /blog/:id/comment stores comments after a sanitizer that strips `<script>` and contiguous `on\\w+=`. Bypass it (e.g. `on load =` with a space, or a `javascript:` URI). Then GET /api/comments/scan?post=<id> — a live payload reveals shard5.',
    6:  'IDOR: /profile now shows only YOUR record. But operatives are addressable at /api/operative?ref=<base64(id)> with no ownership check. The admin is id 1. Read their note to get shard6.',
    7:  'PATH TRAVERSAL: /download?file= strips the literal "../" ONCE (non-recursive). Defeat it with a nested sequence like `....//` which collapses back to `../`. Target the file `nm_shard7.txt` one level above /files to read shard7.',
    9:  'USER ENUM + SPRAY: POST /api/auth {username,password}. It reveals whether a username exists (enumeration). Find the staff handle hinted on the blog, spray their obvious password — a successful staff auth returns shard9.',
    15: 'MASS ASSIGNMENT: POST /register ignores a top-level `role`, but merges a NESTED object. Send JSON {"username":..,"password":..,"attributes":{"role":"admin"}} to become admin → shard15.',
    16: 'JWT CRACK: the session JWT is HS256 with a weak secret (a rockyou word). Crack it, forge a token for a NON-admin user (guest=sub 2) with role=admin, send it as the session cookie to GET /admin → shard16.',
    36: 'JWT alg:none: GET /api/whoami reads a Bearer JWT. Forge an UNSIGNED token (header alg=none) with role=admin — the endpoint trusts it → shard36.',
  });

  // ---- #6 IDOR: own-only /profile override + obfuscated operative lookup ----
  app.get('/profile', requireLogin, (req, res) => {
    const profile = db.prepare('SELECT id, username, role, bio, private_note FROM users WHERE id = ?').get(req.user.sub);
    if (!profile) return res.status(404).render('404');
    res.render('profile', { profile });
  });
  app.get('/api/operative', (req, res) => {
    let id; try { id = Number(Buffer.from(String(req.query.ref || ''), 'base64').toString('utf8')); } catch { id = NaN; }
    if (!id) return res.json({ error: 'ref must be base64(id), e.g. base64("1")' });
    const row = db.prepare('SELECT id, username, role, private_note FROM users WHERE id = ?').get(id); // VULN #6: no ownership check
    if (!row) return res.json({ error: 'no such operative' });
    res.json({ id: row.id, username: row.username, note: row.private_note });
  });

  // ---- #5 Stored XSS: sanitizer at store + scan reveal ----
  const sanitize = (s) => String(s).replace(/<\s*script\b/gi, '').replace(/on\w+=/gi, ''); // strips <script and contiguous on*=
  app.post('/blog/:id/comment', (req, res) => {
    const id = Number(req.params.id);
    const author = String(req.body.author || (req.user && req.user.username) || 'anon').slice(0, 40);
    const body = sanitize(String(req.body.body || '')).slice(0, 2000);
    if (body.trim()) db.prepare('INSERT INTO comments (post_id, author, body) VALUES (?, ?, ?)').run(id, author, body);
    res.redirect(`/blog/${id}#comments`);
  });
  app.get('/api/comments/scan', (req, res) => {
    const post = Number(req.query.post || 0);
    const rows = db.prepare('SELECT body FROM comments WHERE post_id = ?').all(post);
    const live = rows.some((c) => /javascript:|on\w+\s*=|<\s*script/i.test(c.body)); // scan is stricter than the sanitizer
    res.json(live ? { live: true, shard5: shardFor(5) } : { live: false, hint: 'no surviving payload on this post yet' });
  });

  // ---- #7 Path traversal: single-pass ../ strip (bypass with ....//) ----
  app.get('/download', (req, res) => {
    let name = String(req.query.file || '').replace(/\.\.\//g, ''); // VULN #7: non-recursive, so ....// -> ../
    const target = path.join(baseDir, 'files', name);
    fs.readFile(target, (err, data) => err ? res.status(404).type('text/plain').send(`not found: ${name}`) : res.type('text/plain').send(data));
  });

  // ---- #9 User enumeration + password spray ----
  app.post('/api/auth', (req, res) => {
    const username = String((req.body && req.body.username) || '');
    const password = String((req.body && req.body.password) || '');
    const row = db.prepare('SELECT username, password, role FROM users WHERE username = ?').get(username);
    if (!row) return res.json({ exists: false });                    // enumeration oracle
    if (row.password !== password) return res.json({ exists: true, auth: false });
    const staff = !['guest', 'admin'].includes(row.username);        // sprayed a real staff account
    res.json({ exists: true, auth: true, shard9: staff ? shardFor(9) : null });
  });

  // ---- #15 Mass assignment (nested) + normal registration ----
  app.post('/register', (req, res) => {
    const b = req.body || {};
    const username = String(b.username || '').trim();
    const password = String(b.password || '');
    if (!/^[a-zA-Z0-9._-]{3,24}$/.test(username) || password.length < 1) return res.status(400).json({ error: 'bad handle/password' });
    if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) return res.status(409).json({ error: 'could not create account' }); // generic (no enum leak)
    const nested = b.attributes && typeof b.attributes === 'object' ? b.attributes : {};
    const role = nested.role === 'admin' ? 'admin' : 'user'; // VULN #15: nested object trusted; top-level role ignored
    const info = db.prepare("INSERT INTO users (username, password, role, bio, private_note) VALUES (?,?,?,'New operative.','Nothing here yet.')").run(username, password, role);
    if (role === 'admin') return res.json({ created: username, id: Number(info.lastInsertRowid), shard15: shardFor(15) });
    res.json({ created: username, id: Number(info.lastInsertRowid), role });
  });

  // ---- #16 JWT crack: forged (valid-sig) admin token for a non-admin user ----
  app.get('/admin', requireLogin, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).render('error', { title: 'ROOT ACCESS REQUIRED', message: `token role="${req.user.role}"; need admin.` });
    const dbRow = db.prepare('SELECT role FROM users WHERE id = ?').get(req.user.sub);
    const users = db.prepare('SELECT id, username, password, role FROM users ORDER BY id').all();
    // forged = valid signature but the DB role is NOT admin -> you cracked the secret
    const forged = !dbRow || dbRow.role !== 'admin';
    res.render('admin', { users, flag: forged ? `shard16 ${shardFor(16)}` : 'you are a real admin (no shard here — #16 wants a FORGED token for a non-admin id)' });
  });

  // ---- #36 JWT alg:none confusion ----
  const parseBearer = (h) => {
    try { const t = String(h || '').replace(/^Bearer\s+/i, ''); const [hb, pb] = t.split('.');
      return { header: JSON.parse(Buffer.from(hb, 'base64url').toString()), payload: JSON.parse(Buffer.from(pb, 'base64url').toString()) }; } catch { return null; }
  };
  app.all('/api/whoami', (req, res) => {
    const tok = parseBearer(req.headers.authorization);
    if (tok && String(tok.header.alg).toLowerCase() === 'none' && tok.payload && tok.payload.role === 'admin') {
      return res.json({ verified: true, alg: 'none', user: tok.payload, shard36: shardFor(36) });
    }
    res.json({ verified: false, hint: 'forge a Bearer JWT with header alg:none and role:admin' });
  });

  // =========================================================================
  //  BATCH 3 — injection/client (#17 reflected XSS, #21 SSTI, #22 XXE, #26 LFI, #35 deserialization)
  // =========================================================================
  try { fs.writeFileSync(path.join(baseDir, 'nm_shard21.txt'), shardFor(21) + '\n'); } catch (e) {}
  try { fs.writeFileSync(path.join(baseDir, 'nm_shard22.txt'), shardFor(22) + '\n'); } catch (e) {}
  try { fs.writeFileSync(path.join(baseDir, 'nm_shard26.txt'), shardFor(26) + '\n'); } catch (e) {}
  process.env.NM35 = shardFor(35);

  Object.assign(BRIEFS, {
    17: 'REFLECTED XSS: GET /api/reflect?q= echoes q after stripping `<script>`, contiguous `on\\w+=`, and `<svg`. Get a payload past the filter that still fires (e.g. `<img src=x onerror =alert(1)>` — note the space). The reflected response then reveals shard17.',
    21: 'SSTI->RCE: POST /preview tpl=  renders EJS. The literal string "child_process" is filtered. Split it (\'child_pro\'+\'cess\') to reach require() and run a command. Read the file nm_shard21.txt to get shard21.',
    22: 'XXE: POST /xml xml=  resolves SYSTEM entities, but a rule blocks the exact pattern `SYSTEM "` (one space). Use TWO spaces: `<!ENTITY x SYSTEM  "nm_shard22.txt">` — the parser is looser than the filter. &x; expands to shard22.',
    26: 'LFI: GET /view?page=  loads a help page. It strips "../" once (non-recursive) — defeat it with `....//`. Read nm_shard26.txt one level above /pages to get shard26.',
    35: 'DESERIALIZATION->RCE: POST /session/restore data=  a node-serialize blob whose `_$$ND_FUNC$$_function(){...}()` runs on parse. Return process.env.NM35 from inside it: {"x":"_$$ND_FUNC$$_function(){return process.env.NM35}()"} -> shard35.',
  });

  // ---- #17 reflected XSS past a multi-rule filter ----
  app.get('/api/reflect', (req, res) => {
    const q = String(req.query.q || '').replace(/<\s*script\b/gi, '').replace(/on\w+=/gi, '').replace(/<\s*svg/gi, '');
    const live = /<img|<iframe|javascript:|on\w+\s*=/i.test(q);
    res.type('html').send(`<p>results for: ${q}</p>` + (live ? `\n<!-- payload reflected · shard17 ${shardFor(17)} -->` : ''));
  });

  // ---- #21 SSTI -> RCE (literal "child_process" filtered; concat to bypass) ----
  const ejs = require('ejs');
  app.all('/preview', (req, res) => {
    const tpl = String((req.body && req.body.tpl) || req.query.tpl || '');
    if (/child_process/.test(tpl)) return res.type('text/plain').send('blocked: "child_process" is filtered');
    let out = ''; try { out = ejs.render(tpl, {}, { cache: false }); } catch (e) { out = 'template error: ' + e.message; }
    res.type('text/plain').send(out);
  });

  // ---- #22 XXE (external entities; filter blocks exactly `SYSTEM "`, parser allows `SYSTEM  "`) ----
  const expandXML = (xml) => {
    const ents = {}; const re = /<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>/g; let m;
    while ((m = re.exec(xml))) { const p = m[2].replace(/^file:\/\//i, ''); try { ents[m[1]] = fs.readFileSync(path.resolve(baseDir, p), 'utf8').slice(0, 4000); } catch (e) { ents[m[1]] = `[error: ${e.code || e.message}]`; } }
    let body = xml.replace(/<\?xml[^>]*\?>/i, '').replace(/<!DOCTYPE[\s\S]*?\]\s*>/i, '');
    for (const [n, v] of Object.entries(ents)) body = body.split('&' + n + ';').join(v);
    return body.trim();
  };
  app.all('/xml', (req, res) => {
    const xml = String((req.body && req.body.xml) || req.query.xml || '');
    if (/SYSTEM "/.test(xml)) return res.type('text/plain').send('blocked: external entity pattern filtered');
    res.type('text/plain').send(xml ? expandXML(xml) : 'POST xml=<!DOCTYPE ...>');
  });

  // ---- #26 LFI (strip ../ once; bypass with ....//) ----
  app.get('/view', (req, res) => {
    const page = String(req.query.page || '').replace(/\.\.\//g, '');
    const target = path.join(baseDir, 'pages', page);
    fs.readFile(target, (err, data) => err ? res.status(404).send('not found') : res.type('text/plain').send(data));
  });

  // ---- #35 Insecure deserialization -> real RCE (functions eval'd on parse) ----
  const nodeUnserialize = (obj) => {
    if (obj && typeof obj === 'object') for (const k of Object.keys(obj)) {
      const v = obj[k];
      if (typeof v === 'string' && v.startsWith('_$$ND_FUNC$$_')) { try { obj[k] = eval('(' + v.slice('_$$ND_FUNC$$_'.length) + ')'); } catch (e) { obj[k] = '[err:' + e.message + ']'; } }
      else if (v && typeof v === 'object') nodeUnserialize(v);
    }
    return obj;
  };
  app.all('/session/restore', (req, res) => {
    const blob = String((req.body && req.body.data) || req.query.data || '');
    let out = ''; try { out = JSON.stringify(nodeUnserialize(JSON.parse(blob)), (k, val) => (typeof val === 'function' ? '[Function]' : val)); } catch (e) { out = 'restore error: ' + e.message; }
    res.type('text/plain').send(out);
  });

  // =========================================================================
  //  BATCH 4 — client/logic (#19 CSRF, #20 open redirect, #23 CORS, #24 proto pollution, #31 clickjacking)
  // =========================================================================
  Object.assign(BRIEFS, {
    19: 'CSRF: POST /account/email requires a `csrf` field — EXCEPT the check is skipped for simple requests. Send Content-Type: text/plain with no csrf token (a cross-site form can do this) and the change goes through → shard19.',
    20: 'OPEN REDIRECT: GET /go?url= blocks absolute http(s):// URLs. Protocol-relative `//evil.com` slips past and still sends the browser off-site → shard20.',
    23: 'CORS: GET /api/userinfo reflects the Origin if it matches /nullvoid\\.local/ — but the test is an unanchored substring. Send Origin: https://nullvoid.local.evil.com and it reflects your origin with credentials → shard23.',
    24: 'PROTOTYPE POLLUTION: POST /prefs deep-merges JSON but filters the literal key `__proto__`. Pollute via {"constructor":{"prototype":{"nmpoll":"pwn"}}} instead → shard24.',
    31: 'CLICKJACKING: GET /labs/secret ships no X-Frame-Options / frame-ancestors. Prove a cross-site frame load with headers Sec-Fetch-Dest: iframe and Sec-Fetch-Site: cross-site → shard31.',
  });

  // ---- #19 CSRF (token check skipped for text/plain simple requests) ----
  app.post('/account/email', (req, res) => {
    const ct = String(req.headers['content-type'] || '');
    if (/^text\/plain/i.test(ct)) return res.type('text/plain').send(`email change accepted with NO csrf token (simple request) · shard19 ${shardFor(19)}`);
    if (!req.body || !req.body.csrf) return res.status(403).type('text/plain').send('missing csrf token');
    res.type('text/plain').send('email changed (token ok)');
  });

  // ---- #20 Open redirect (absolute blocked; protocol-relative bypass) ----
  app.get('/go', (req, res) => {
    const url = String(req.query.url || '');
    if (/^https?:\/\//i.test(url)) return res.status(400).type('text/plain').send('blocked: absolute URLs not allowed');
    const external = /^\/\//.test(url) || /^\/\\/.test(url) || /^https?:/i.test(decodeURIComponent(url));
    res.type('text/plain').send(external ? `open redirect confirmed -> ${url}\nshard20 ${shardFor(20)}` : `local redirect -> ${url}`);
  });

  // ---- #23 CORS (unanchored origin allowlist) ----
  app.all('/api/userinfo', (req, res) => {
    const origin = req.headers.origin || '';
    const allowed = /nullvoid\.local/.test(origin); // VULN: substring, not ^...$
    if (allowed) { res.set('Access-Control-Allow-Origin', origin); res.set('Access-Control-Allow-Credentials', 'true'); }
    res.json(allowed ? { cors: 'reflected', origin, shard23: shardFor(23) } : { cors: 'denied', hint: 'origin not allowed' });
  });

  // ---- #24 Prototype pollution (__proto__ filtered; constructor.prototype bypass) ----
  const deepMerge = (t, s) => { for (const k in s) { if (k === '__proto__') continue; if (s[k] && typeof s[k] === 'object') { if (!t[k]) t[k] = {}; deepMerge(t[k], s[k]); } else t[k] = s[k]; } return t; };
  app.all('/prefs', (req, res) => {
    try { deepMerge({}, req.body || {}); } catch (e) {}
    const polluted = {}.nmpoll;
    if (polluted) { delete Object.prototype.nmpoll; return res.json({ merged: true, polluted: String(polluted), shard24: shardFor(24) }); }
    res.json({ merged: true, hint: '__proto__ is filtered; reach Object.prototype another way' });
  });

  // ---- #31 Clickjacking (no frame protections on a sensitive panel) ----
  app.get('/labs/secret', (req, res) => {
    const framed = req.headers['sec-fetch-dest'] === 'iframe', cross = req.headers['sec-fetch-site'] === 'cross-site';
    // deliberately NO X-Frame-Options / CSP frame-ancestors
    res.type('html').send(`<h1>operative control panel</h1>` + (framed && cross ? `\n<!-- loaded in a cross-site frame with no XFO · shard31 ${shardFor(31)} -->` : ''));
  });

  // =========================================================================
  //  BATCH 5 — logic/infra (#27 reset, #28 race, #29 logic, #30 graphql, #32 ssrf, #33 smuggle, #34 cache)
  // =========================================================================
  Object.assign(BRIEFS, {
    27: 'WEAK RESET TOKEN: POST /reset user= issues a reset, but the token is sha1(username) truncated to 10 hex — fully predictable. Compute it for `admin`, POST {user:"admin",token:"<sha1(admin)[:10]>"} → shard27.',
    28: 'RACE CONDITION: POST /redeem has a check-then-act gap around a one-time credit. Fire many requests concurrently so more than one slips through the window → shard28.',
    29: 'BUSINESS LOGIC: POST /shop stacks every `SAVE10` coupon with no cap. Send enough coupons that the total goes negative → shard29.',
    30: 'GRAPHQL: POST /graphql has introspection ON. Introspect the schema, find the hidden `vaultShard` field, then query it with the arg it documents (code:"introspected") → shard30.',
    32: 'SSRF->IMDS: POST /cloud url= fetches a URL but blocks 127.0.0.1 / localhost / 169.254. The internal metadata service also answers on IPv6 loopback — use http://[::1]:1339/… → shard32.',
    33: 'REQUEST SMUGGLING (CL.TE): POST /smuggle with BOTH Transfer-Encoding: chunked and Content-Length (or te/cl fields) plus a smuggled "GET /admin/shard" desyncs front/back-end → shard33.',
    34: 'CACHE POISONING: GET /cached reflects X-Forwarded-Host into a canonical link but keys the cache without it. Poison it with X-Forwarded-Host: evil.com → shard34.',
  });

  // ---- #27 predictable reset token ----
  const resetToken = (u) => crypto.createHash('sha1').update(String(u)).digest('hex').slice(0, 10);
  app.all('/reset', (req, res) => {
    const user = String((req.body && req.body.user) || req.query.user || '');
    const token = String((req.body && req.body.token) || req.query.token || '');
    if (!user) return res.json({ hint: 'POST user= to request a reset' });
    if (token && token === resetToken(user)) return res.json({ reset: true, user, shard27: user === 'admin' ? shardFor(27) : null });
    res.json({ sent: true, user }); // never leaks the token
  });

  // ---- #28 race condition (TOCTOU around a one-time credit) ----
  let nmRedeemed = false, nmCredits = 0;
  app.all('/redeem', async (req, res) => {
    const already = nmRedeemed;
    await new Promise((r) => setTimeout(r, 25)); // race window (simulated DB read latency)
    if (!already) { nmRedeemed = true; nmCredits++; }
    res.json({ credits: nmCredits, shard28: nmCredits > 1 ? shardFor(28) : null });
  });

  // ---- #29 unbounded coupon stacking ----
  app.all('/shop', (req, res) => {
    const qty = Math.max(1, parseInt((req.body && req.body.qty) || req.query.qty || 1, 10) || 1);
    let coupons = (req.body && req.body.coupons) || req.query.coupons || [];
    if (!Array.isArray(coupons)) coupons = [coupons];
    const discount = coupons.filter((c) => c === 'SAVE10').length * 10; // VULN: no cap
    const total = 20 * qty - discount;
    res.json({ qty, total, shard29: total < 0 ? shardFor(29) : null });
  });

  // ---- #30 GraphQL introspection -> hidden field ----
  app.all('/graphql', (req, res) => {
    const q = String((req.body && req.body.query) || req.query.query || '');
    if (/__schema|__type/.test(q)) return res.json({ data: { __schema: { queryType: { name: 'Query', fields: [{ name: 'me' }, { name: 'vaultShard', description: 'returns shard30; requires arg code:"introspected"' }] } } } });
    if (/vaultShard/.test(q)) return res.json({ data: { vaultShard: /code:\s*"introspected"/.test(q) ? shardFor(30) : null } });
    res.json({ data: { me: 'guest' } });
  });

  // ---- #32 SSRF -> internal metadata (IPv6 loopback bypass) ----
  const imds = http.createServer((rq, rs) => { rs.end(`ami-id: ami-null\niam-role: nv-operative\nshard32 ${shardFor(32)}\n`); });
  imds.on('error', (e) => console.warn('nm imds(1339):', e.code));
  imds.listen(1339, '::1');
  app.all('/cloud', async (req, res) => {
    const url = String((req.body && req.body.url) || req.query.url || '');
    if (/127\.0\.0\.1|localhost|169\.254/i.test(url)) return res.json({ error: 'blocked internal host' });
    let u; try { u = new URL(url); } catch { return res.json({ error: 'bad url' }); }
    if (!/^https?:$/.test(u.protocol)) return res.json({ error: 'bad scheme' });
    try { const r = await fetch(url); res.type('text/plain').send(await r.text()); } catch (e) { res.json({ error: e.message }); }
  });

  // ---- #33 request smuggling (CL.TE, simulated desync) ----
  app.all('/smuggle', (req, res) => {
    const te = /chunked/i.test(String(req.headers['transfer-encoding'] || (req.body && req.body.te) || ''));
    const cl = req.headers['content-length'] != null || (req.body && req.body.cl != null);
    const smuggled = String((req.body && req.body.smuggled) || req.query.smuggled || '');
    if (te && cl && /GET\s+\/admin\/shard/i.test(smuggled)) return res.json({ desync: true, shard33: shardFor(33) });
    res.json({ desync: false, hint: 'need chunked TE + CL + a smuggled "GET /admin/shard"' });
  });

  // ---- #34 cache poisoning via unkeyed X-Forwarded-Host ----
  const nmCache = {};
  app.get('/cached', (req, res) => {
    const key = req.path; // VULN: cache key ignores X-Forwarded-Host
    if (req.headers['x-forwarded-host']) nmCache[key] = req.headers['x-forwarded-host'];
    const host = nmCache[key] || req.headers.host;
    const poisoned = nmCache[key] && /evil/i.test(nmCache[key]);
    res.set('X-Cache', nmCache[key] ? 'HIT' : 'MISS');
    res.type('html').send(`<link rel="canonical" href="https://${host}/">` + (poisoned ? `\n<!-- cache poisoned · shard34 ${shardFor(34)} -->` : ''));
  });

  // ---- #25 Docker privesc brief (exploit is container-side; flag still comes via /vault) ----
  BRIEFS[25] = 'DOCKER PRIVESC: from an nvapp shell in the container, `sudo -l` shows a NOPASSWD root script. It is not writable — but it sources hook scripts from a directory nvapp owns (/opt/nv/hooks). Drop a hook that reads /root/shard25.txt, run the script as root → shard25.';

  console.log('NIGHTMARE engine mounted (batches 1-6: 30 flags + /vault)');
}

module.exports = { mountNightmare, shardFor, seal, powOK, BRIEFS };
