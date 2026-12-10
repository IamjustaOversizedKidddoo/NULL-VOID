// NULL//VOID: an intentionally vulnerable training app.
// Run it on localhost only. Never expose it to the internet.
const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const SECURE = process.env.SECURE_MODE === 'true';
const HARD = !SECURE && (process.env.HARD_MODE === 'true' || process.env.HARD === 'true');
const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || '127.0.0.1';

// hard mode keeps its own database and scoreboard, separate from easy mode
if (HARD && !process.env.DB_FILE) process.env.DB_FILE = path.join(__dirname, 'data', 'neon-hard.db');
const { db, seedIfEmpty } = require('./db');
const BASE_FLAGS = require('./flags');
const HARD_FLAGS = require('./flags-hard');
const EXTRA_FLAGS = require('./flags-extra');
// In hard mode the trivial base vulns are replaced by harder variants; only these base
// flags stay reachable, plus the 8 hard flags. (#1->#11, #4->#17, #8->#16, #10->#11.)
const HARD_BASE_IDS = [2, 3, 5, 6, 7, 9];
const FLAGS = HARD ? BASE_FLAGS.filter((f) => HARD_BASE_IDS.includes(f.id)).concat(HARD_FLAGS).concat(EXTRA_FLAGS) : BASE_FLAGS;
const { mountHard } = require('./hard');
const { mountExtra } = require('./extra');
const flag = (id) => FLAGS.find((f) => f.id === id).flag;
const uploadsDir = path.join(__dirname, 'uploads');

// VULN #8: JWT signed with a guessable secret. In HARD mode the secret is NOT leaked
// anywhere — it must be cracked offline (it is a common word found in rockyou.txt).
const JWT_SECRET = SECURE ? crypto.randomBytes(32).toString('hex') : (HARD ? 'butterfly' : 'secret');

seedIfEmpty();
const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(cookieParser());

// ---------- tiny JWT (HS256) ----------
const b64u = (s) => Buffer.from(s).toString('base64url');
const hmac = (data) => crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
function signToken(payload) {
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify(payload));
  return `${h}.${p}.${hmac(`${h}.${p}`)}`;
}
function verifyToken(token) {
  try {
    const [h, p, s] = String(token).split('.');
    const expected = hmac(`${h}.${p}`);
    if (!s || s.length !== expected.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(s), Buffer.from(expected))) return null;
    return JSON.parse(Buffer.from(p, 'base64url').toString());
  } catch {
    return null;
  }
}

// ---------- session ----------
app.use((req, res, next) => {
  const claims = verifyToken(req.cookies.session);
  let user = null;
  if (claims) {
    if (SECURE) {
      // Fixed: never trust role from the token, load it from the DB
      const row = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(claims.sub);
      if (row) user = { sub: row.id, username: row.username, role: row.role };
    } else {
      user = claims; // VULN #8: role claim trusted blindly, intentional
    }
  }
  req.user = user;
  res.locals.user = user;
  res.locals.secure = SECURE;
  res.locals.hard = HARD;
  res.locals.flagTotal = FLAGS.length;
  res.locals.solvedCount = db.prepare('SELECT COUNT(*) AS n FROM solves').get().n;
  next();
});

const requireLogin = (req, res, next) => (req.user ? next() : res.redirect('/login'));

// ---------- static (VULN #1 and #10) ----------
if (SECURE || HARD) {
  // easy-mode freebies removed: no robots.txt breadcrumb, no backup folder, no .env on disk
  app.use(['/backup', '/robots.txt', '/.env'], (req, res) => res.status(404).render('404'));
}
// VULN #10: dotfiles (.env) served from the web root, intentional (easy mode only)
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: (SECURE || HARD) ? 'ignore' : 'allow' }));

// ---------- pages ----------
app.get('/', (req, res) => {
  const posts = db.prepare('SELECT * FROM posts ORDER BY id DESC LIMIT 3').all();
  res.render('home', { posts });
});

// Field Manual: a from-scratch, plain-language teaching page. Static content, no vuln logic.
app.get('/manual', (req, res) => res.render('manual'));

app.get('/login', (req, res) => res.render('login', { error: null, query: null }));

const failedLogins = new Map(); // used by SECURE_MODE lockout only
app.post('/login', (req, res) => {
  const username = String(req.body.username || '');
  const password = String(req.body.password || '');
  let row;

  if (SECURE) {
    const rec = failedLogins.get(username) || { n: 0, until: 0 };
    if (rec.until > Date.now()) {
      return res.status(429).render('login', { error: 'Too many attempts. Go touch grass for 5 minutes, then try again.', query: null });
    }
    row = db.prepare('SELECT * FROM users WHERE username = ? AND password = ?').get(username, password);
    if (!row) {
      rec.n += 1;
      if (rec.n >= 5) { rec.until = Date.now() + 5 * 60 * 1000; rec.n = 0; }
      failedLogins.set(username, rec);
      return res.status(401).render('login', { error: 'Nope. Wrong username or password. The door remains unimpressed.', query: null });
    }
    failedLogins.delete(username);
  } else {
    // VULN #3: SQL built by string concatenation, intentional
    const q = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    try {
      row = db.prepare(q).get();
    } catch (e) {
      // easy mode leaks the query + error; hard mode stays blind
      if (HARD) return res.status(401).render('login', { error: 'Nope. Wrong username or password. The door remains unimpressed.', query: null });
      // VULN: verbose SQL errors, intentional
      return res.status(500).render('login', { error: `SQL ERROR: ${e.message}`, query: q });
    }
    if (!row) {
      if (HARD) return res.status(401).render('login', { error: 'Nope. Wrong username or password. The door remains unimpressed.', query: null });
      // VULN #9: different messages reveal which usernames exist, intentional
      const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
      const error = exists ? 'ACCESS DENIED: that operative exists, but that is NOT their passphrase. Awkward.' : 'ACCESS DENIED: no such operative. You made them up. We can tell.';
      return res.status(401).render('login', { error, query: null });
    }
  }

  res.cookie('session', signToken({ sub: row.id, username: row.username, role: row.role }), {
    httpOnly: SECURE, // VULN: readable by JavaScript (XSS can steal it), intentional
    sameSite: 'lax',
  });

  const bypassed = !SECURE && (row.username !== username || row.password !== password);
  if (bypassed) {
    return res.render('flag', {
      title: 'AUTHENTICATION BYPASSED',
      text: `The query let you in as "${row.username}" without the right password. The password check was technically present, emotionally absent.`,
      flag: flag(3),
      next: '/dashboard',
    });
  }
  res.redirect('/dashboard');
});

app.get('/logout', (req, res) => {
  res.clearCookie('session');
  res.redirect('/');
});

app.get('/register', (req, res) => res.render('register', { error: null }));
app.post('/register', (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^[a-zA-Z0-9._-]{3,24}$/.test(username) || password.length < 1) {
    return res.status(400).render('register', { error: 'Handle must be 3-24 chars: letters, digits, . _ -' });
  }
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) {
    // VULN #9: confirms the username exists, intentional
    return res.status(409).render('register', { error: SECURE ? 'Could not create account.' : `Operative "${username}" already exists.` });
  }
  // VULN #15 (HARD): role taken straight from the submitted form (mass assignment)
  const role = HARD && /^(admin|user)$/.test(String(req.body.role || '')) ? String(req.body.role) : 'user';
  const info = db.prepare("INSERT INTO users (username, password, role, bio, private_note) VALUES (?, ?, ?, 'New operative.', 'Nothing here yet.')")
    .run(username, password, role);
  res.cookie('session', signToken({ sub: Number(info.lastInsertRowid), username, role }), { httpOnly: SECURE, sameSite: 'lax' });
  if (HARD && role === 'admin') {
    return res.render('flag', {
      title: 'MASS ASSIGNMENT',
      text: 'The registration form trusted a "role" field you were never meant to send. You applied for an intern account and got hired as admin. Same energy as writing "CEO" on your own name tag.',
      flag: flag(15),
      next: '/admin',
    });
  }
  res.redirect('/dashboard');
});

app.get('/dashboard', requireLogin, (req, res) => {
  const me = db.prepare('SELECT id, username, role, bio, private_note FROM users WHERE id = ?').get(req.user.sub);
  res.render('dashboard', { me, token: req.cookies.session });
});

app.get('/profile', requireLogin, (req, res) => {
  const id = Number(req.query.id || req.user.sub);
  if (SECURE && id !== req.user.sub && req.user.role !== 'admin') {
    return res.status(403).render('error', { title: '403', message: 'You can only view your own profile. Nosy.' });
  }
  // VULN #6: no ownership check, any id works (IDOR), intentional
  const profile = db.prepare('SELECT id, username, role, bio, private_note FROM users WHERE id = ?').get(id);
  if (!profile) return res.status(404).render('404');
  res.render('profile', { profile });
});

app.get('/blog', (req, res) => {
  const posts = db.prepare('SELECT * FROM posts ORDER BY id DESC').all();
  res.render('blog', { posts });
});

app.get('/blog/:id', (req, res) => {
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(Number(req.params.id));
  if (!post) return res.status(404).render('404');
  const comments = db.prepare('SELECT * FROM comments WHERE post_id = ? ORDER BY id').all(post.id);
  res.render('post', { post, comments });
});

app.post('/blog/:id/comment', (req, res) => {
  const id = Number(req.params.id);
  const author = String(req.body.author || (req.user && req.user.username) || 'anon').slice(0, 40);
  const body = String(req.body.body || '').slice(0, 2000);
  if (body.trim()) {
    // VULN #5: stored as-is and rendered unescaped (see views/post.ejs), intentional
    db.prepare('INSERT INTO comments (post_id, author, body) VALUES (?, ?, ?)').run(id, author, body);
  }
  res.redirect(`/blog/${id}#comments`);
});

// naive blocklist filter used only in HARD mode (bypassable)
const naiveFilter = (s) => s.replace(/<\s*script[^>]*>/gi, '').replace(/<\s*\/\s*script\s*>/gi, '');
app.get('/search', (req, res) => {
  const q = String(req.query.q || '');
  const like = `%${q}%`;
  const results = q ? db.prepare('SELECT * FROM posts WHERE title LIKE ? OR body LIKE ?').all(like, like) : [];
  // VULN #4: q echoed unescaped. HARD mode runs it through a weak filter first (still bypassable).
  const reflect = HARD ? naiveFilter(q) : q;
  res.render('search', { q, reflect, results });
});

app.get('/downloads', (req, res) => {
  const files = fs.readdirSync(path.join(__dirname, 'files'));
  res.render('downloads', { files });
});

app.get('/download', (req, res) => {
  const name = String(req.query.file || '');
  const base = path.join(__dirname, 'files');
  // VULN #7: user input joined into the path, so ../ escapes the folder, intentional
  const target = SECURE ? path.join(base, path.basename(name)) : path.join(base, name);
  if (SECURE && !target.startsWith(base + path.sep)) return res.status(403).send('Forbidden');
  fs.readFile(target, (err, data) => {
    if (err) return res.status(404).type('text/plain').send(`File not found: ${name}`);
    res.type('text/plain').send(data);
  });
});

app.get('/admin', requireLogin, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).render('error', {
      title: 'ROOT ACCESS REQUIRED',
      message: `Your session token says role="${req.user.role}". Only role="admin" may enter. The bouncer checked your wristband and laughed a little.`,
    });
  }
  const users = db.prepare('SELECT id, username, password, role FROM users ORDER BY id').all();
  let adminFlag = HARD ? null : flag(8);
  if (HARD) {
    // forged token = cracked the JWT secret (DB role is not admin). Otherwise you got here via mass assignment.
    const dbRow = db.prepare('SELECT role FROM users WHERE id = ?').get(req.user.sub);
    adminFlag = (dbRow && dbRow.role === 'admin') ? flag(15) : flag(16);
  }
  res.render('admin', { users, flag: adminFlag });
});

// ---------- XSS detection (gives the flag when an alert() actually fires) ----------
const XSS_RE = /<\s*script|on\w+\s*=|javascript:|<\s*svg|<\s*img|<\s*iframe/i;
app.post('/api/xss', (req, res) => {
  if (SECURE) return res.json({ flag: null });
  let u;
  try { u = new URL(String(req.body.page || ''), 'http://lab'); } catch { return res.json({ flag: null }); }
  // search: easy mode reflects raw; hard mode reflects the filtered value (bypass needed)
  if (u.pathname === '/search') {
    const raw = u.searchParams.get('q') || '';
    const reflected = HARD ? naiveFilter(raw) : raw;
    if (XSS_RE.test(reflected)) return res.json({ flag: HARD ? flag(17) : flag(4) });
  }
  // stored XSS in blog comments (both modes)
  const m = u.pathname.match(/^\/blog\/(\d+)$/);
  if (m) {
    const bad = db.prepare('SELECT body FROM comments WHERE post_id = ?').all(Number(m[1])).some((c) => XSS_RE.test(c.body));
    if (bad) return res.json({ flag: flag(5) });
  }
  // HARD: stored XSS via uploaded file (svg/html served with its real content-type)
  if (HARD && u.pathname.startsWith('/uploads/')) {
    const f = path.join(uploadsDir, path.basename(u.pathname));
    try { if (XSS_RE.test(fs.readFileSync(f, 'utf8'))) return res.json({ flag: flag(18) }); } catch {}
  }
  res.json({ flag: null });
});

// ---------- scoreboard ----------
// display-only joke names (flags.js stays untouched)
const FUNNY = {
  1: 'Robots.txt: a "do not enter" sign that lists the rooms',
  2: 'guest/guest, the password of champions',
  3: "One apostrophe walks into a database",
  4: 'The parrot repeats everything, including crimes',
  5: 'Graffiti that runs JavaScript',
  6: "Reading a colleague's diary by changing one number",
  7: 'Dot dot slash, the hokey pokey of file systems',
  8: 'Forge a VIP wristband out of crayon',
  9: 'Who goes there? (It was Kenji. It is always Kenji.)',
  10: 'The secret file was just... sitting there',
  11: 'Knock on every door until an API answers',
  12: '20 Questions, but with a database',
  13: '"It only runs ping" — famous last words',
  14: 'Teach the server to fetch, regret it',
  15: 'Write "admin" on your own name tag',
  16: 'Guess the password to the password',
  17: 'The filter blocked one tag. There are others.',
  18: 'A cat picture that does crimes',
  19: 'A form the victim never meant to submit',
  20: 'A trusted link that dumps you somewhere nasty',
  21: 'The preview box runs your code. Oops.',
  22: "XML that reads the server's diary",
  23: 'An API that lets any website peek',
  24: 'Poisoning the object everyone shares',
  25: 'From web shell to root, the full climb',
  26: 'The help page that reads the whole disk',
  27: 'A reset link a toddler could guess',
  28: 'One coupon, redeemed twice at once',
  29: 'Buy -999999 stickers, get rich',
  30: 'The API that hands you its blueprints',
  31: 'An invisible iframe steals the click',
  32: 'SSRF that walks off with the cloud keys',
  33: 'Two requests smuggled down one pipe',
  34: 'Poison the cache, hit every visitor',
  35: 'A saved session that runs code on load',
  36: 'A token that signed itself with nothing',
};
function scoreboard(req, res, message) {
  const solved = new Set(db.prepare('SELECT flag_id FROM solves').all().map((r) => r.flag_id));
  const rows = FLAGS.map((f) => ({ id: f.id, name: FUNNY[f.id] || f.name, category: f.category, solved: solved.has(f.id) }));
  res.locals.solvedCount = solved.size;
  res.render('scoreboard', { rows, message });
}
app.get('/scoreboard', (req, res) => scoreboard(req, res, null));
app.post('/scoreboard', (req, res) => {
  const submitted = String(req.body.flag || '').trim();
  const hit = FLAGS.find((f) => f.flag === submitted);
  if (!hit) return scoreboard(req, res, { ok: false, text: 'Invalid flag. That is not a flag, that is a cry for help. Keep digging.' });
  db.prepare('INSERT OR IGNORE INTO solves (flag_id) VALUES (?)').run(hit.id);
  scoreboard(req, res, { ok: true, text: `Flag #${hit.id} captured: ${FUNNY[hit.id] || hit.name}. Absolute menace. Well done.` });
});

if (HARD) mountHard(app, { db, express, flag, baseDir: __dirname, uploadsDir, XSS_RE });
if (HARD) mountExtra(app, { db, express, flag, baseDir: __dirname, requireLogin });

app.use((req, res) => res.status(404).render('404'));

app.listen(PORT, HOST, () => {
  const mode = SECURE ? 'SECURE' : HARD ? 'HARD' : 'easy';
  console.log(`NULL//VOID running at http://${HOST}:${PORT}  (mode=${mode})`);
  if (HOST !== '127.0.0.1' && HOST !== 'localhost' && !process.env.IN_DOCKER) {
    console.warn('WARNING: listening beyond localhost. This app is intentionally insecure.');
  }
});
