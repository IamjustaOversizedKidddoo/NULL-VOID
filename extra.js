// EXTRA (Level-3) routes: more web-attack classes for practice.
// Mounted only when HARD_MODE=true. Localhost-only training lab. Every vuln here is intentional.
const ejs = require('ejs');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');

// mimics the vulnerable `node-serialize`: evaluates attacker-supplied function markers (RCE)
function nodeUnserialize(obj) {
  if (obj && typeof obj === 'object') {
    for (const k in obj) {
      if (typeof obj[k] === 'string' && obj[k].startsWith('_$$ND_FUNC$$_')) {
        obj[k] = eval('(' + obj[k].slice('_$$ND_FUNC$$_'.length) + ')'); // VULN #35
      } else if (obj[k] && typeof obj[k] === 'object') {
        nodeUnserialize(obj[k]);
      }
    }
  }
  return obj;
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// --- minimal XML entity expander (deliberately resolves external SYSTEM entities = XXE) ---
function expandEntities(xml, baseDir) {
  const ents = {};
  const re = /<!ENTITY\s+(\w+)\s+(SYSTEM\s+)?"([^"]*)"\s*>/g;
  let m;
  while ((m = re.exec(xml))) {
    const name = m[1], system = !!m[2], val = m[3];
    if (system) {
      const p = val.replace(/^file:\/\//i, '');
      try { ents[name] = fs.readFileSync(path.resolve(p), 'utf8').slice(0, 4000); } // VULN #22: arbitrary file read
      catch (e) { ents[name] = `[error: ${e.code || e.message}]`; }
    } else {
      ents[name] = val;
    }
  }
  let body = xml.replace(/<\?xml[^>]*\?>/i, '').replace(/<!DOCTYPE[\s\S]*?(\]\s*)?>/i, '');
  for (const [n, v] of Object.entries(ents)) body = body.split('&' + n + ';').join(v);
  return body.trim();
}

// --- naive recursive merge (deliberately walks __proto__ = prototype pollution) ---
function merge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]); // VULN #24: no __proto__ guard
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function mountExtra(app, ctx) {
  const { db, flag, baseDir, requireLogin } = ctx;
  const LAB = ['http://127.0.0.1:8080', 'http://localhost:8080'];
  const render = (res, o) => res.render('lab', Object.assign({ title: '', kicker: '', body: '' }, o));

  // email column for the CSRF target (added once, ignored if present)
  try { db.exec("ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''"); } catch (e) { /* already exists */ }
  db.prepare("UPDATE users SET email = username || '@nullvoid.test' WHERE email IS NULL OR email = ''").run();

  // flag file for the XXE target
  fs.writeFileSync(path.join(baseDir, 'flag_xxe.txt'), flag(22) + '\n');

  // index of the extra labs
  app.get('/labs', (req, res) => render(res, {
    title: 'EXTRA LABS', kicker: "// bonus vulns · the director's cut",
    body: `<p class="dim">Eighteen more attack classes, because you asked for every single one.</p>
    <div class="grid">
      <a class="card" href="/account"><span class="meta">#19 · CSRF</span><h3>Account settings</h3><p>A form with zero forgery protection. Also changes state on a GET.</p></a>
      <a class="card" href="/go?next=/labs"><span class="meta">#20 · Open redirect</span><h3>Link redirector</h3><p>Sends you anywhere. Even off-site. Especially off-site.</p></a>
      <a class="card" href="/preview"><span class="meta">#21 · SSTI</span><h3>Template preview</h3><p>Renders your input as server-side template code. That is RCE.</p></a>
      <a class="card" href="/xml"><span class="meta">#22 · XXE</span><h3>XML importer</h3><p>Resolves external entities and reads files off disk.</p></a>
      <a class="card" href="/api/userinfo"><span class="meta">#23 · CORS</span><h3>/api/userinfo</h3><p>Reflects any Origin and allows credentials. Read it cross-site.</p></a>
      <a class="card" href="/prefs"><span class="meta">#24 · Prototype pollution</span><h3>Preferences</h3><p>Deserializes your cookie and merges it, trustingly.</p></a>
      <a class="card" href="/view?page=about"><span class="meta">#26 · LFI</span><h3>Knowledge base</h3><p>Loads any file by name. <code>../</code> goes exploring.</p></a>
      <a class="card" href="/reset?user=admin"><span class="meta">#27 · Weak reset</span><h3>Password reset</h3><p>Reset token derived from the public username. No secret.</p></a>
      <a class="card" href="/redeem?code=FREE2077"><span class="meta">#28 · Race condition</span><h3>Gift coupon</h3><p>Single-use, unless you redeem it twice at once.</p></a>
      <a class="card" href="/shop"><span class="meta">#29 · Business logic</span><h3>Company store</h3><p>Negative quantities refund you into a fortune.</p></a>
      <a class="card" href="/graphql"><span class="meta">#30 · GraphQL</span><h3>/graphql</h3><p>Introspection is on; a hidden field leaks a secret.</p></a>
      <a class="card" href="/labs/clickjack"><span class="meta">#31 · Clickjacking</span><h3>UI redress</h3><p>No X-Frame-Options, so anyone can frame the lab.</p></a>
      <a class="card" href="/cloud"><span class="meta">#32 · SSRF to IMDS</span><h3>Cloud metadata</h3><p>SSRF the import feature into the instance metadata service and steal credentials.</p></a>
      <a class="card" href="/smuggle"><span class="meta">#33 · Request smuggling</span><h3>Edge proxy demo</h3><p>CL.TE desync: hide a second request past the front-end.</p></a>
      <a class="card" href="/cached"><span class="meta">#34 · Cache poisoning</span><h3>Edge cache</h3><p>The cache key ignores a header the page reflects.</p></a>
      <a class="card" href="/session/restore"><span class="meta">#35 · Deserialization RCE</span><h3>Session restore</h3><p>A node-serialize-style blob that runs functions on parse.</p></a>
      <a class="card" href="/legacy"><span class="meta">#36 · JWT alg:none</span><h3>Legacy token check</h3><p>Forge an unsigned admin token the server still trusts.</p></a>
    </div>
    <p class="dim">#25 (root on the box) lives in the Docker build &mdash; see <code>README-DOCKER.md</code>. Chain a web RCE (#21 or the ping tool) into a shell, then escalate.</p>
    <div class="panel" style="margin-top:28px">
      <span class="meta">#37&ndash;#104 · NIGHTMARE-100</span>
      <h3>Sixty-eight more, and they bite back</h3>
      <p class="dim">These eighteen are the warm-up. The scoreboard goes to <b>100</b>. Flags #37&ndash;#104 are hardened multi-step chains &mdash; no single request works any more. For each: <code>GET /vault?id=N</code> for the brief, exploit the bug to recover a shard, grind proof-of-work, <code>POST /vault</code>, decode the sealed flag. Full notes in <code>NIGHTMARE-GUIDE.md</code> and <code>DOMAIN-WALKTHROUGH.md</code>.</p>
      <p><a class="btn btn-sm" href="/vault?id=37">Open a vault brief</a> <a class="btn btn-ghost btn-sm" href="/scoreboard">All 100 on the scoreboard</a> <a class="btn btn-ghost btn-sm" href="/manual">Read the NIGHTMARE briefing</a></p>
    </div>` }));

  // ===== #19 CSRF =====
  app.get('/account', requireLogin, (req, res) => {
    const me = db.prepare('SELECT username, email FROM users WHERE id = ?').get(req.user.sub) || {};
    render(res, {
      title: 'ACCOUNT', kicker: '// account settings · now with 0% forgery protection',
      body: `<p class="dim">Signed in as <b>@${esc(me.username)}</b>. Current email: <b>${esc(me.email)}</b></p>
      <form method="post" action="/account/email" class="form inline">
        <input name="email" value="${esc(me.email)}">
        <button class="btn" type="submit">Save email</button>
      </form>
      <p class="dim">No CSRF token on this form. It also changes your email on a plain GET, which an <code>&lt;img src="/account/email?email=..."&gt;</code> on any other site can trigger while you are logged in.</p>
      <p class="dim">Capture it: make the change happen from a request with no same-site Referer (a forged cross-site request) and set the email to <code>attacker@evil.test</code>.</p>` });
  });
  const changeEmail = (req, res) => {
    if (!req.user) return res.redirect('/login');
    const email = String((req.body && req.body.email) || req.query.email || '').slice(0, 120);
    db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, req.user.sub);
    const ref = String(req.headers.referer || '');
    const forged = !LAB.some((o) => ref.startsWith(o)); // no/foreign Referer = cross-site
    const got = forged && /attacker@evil\.test/i.test(email);
    render(res, {
      title: 'EMAIL CHANGED', kicker: '// account settings',
      body: `<div class="alert ok">Email set to ${esc(email)}.</div>` + (got
        ? `<div class="flagbox"><span>FLAG #19</span><code>${flag(19)}</code></div>
           <p class="dim">That request carried no same-site Referer &mdash; exactly what a victim's browser sends when an attacker's page forges the request. No token stopped it.</p>`
        : `<p class="dim">To capture the flag, trigger this from outside the site (no same-site Referer) with the email <code>attacker@evil.test</code>.</p>`) });
  };
  app.post('/account/email', changeEmail);
  app.get('/account/email', changeEmail); // VULN #19: state-changing GET

  // ===== #20 Open redirect =====
  app.get('/go', (req, res) => {
    const next = String(req.query.next || '');
    let ext = false;
    try { const u = new URL(next, LAB[0]); ext = /^https?:$/.test(u.protocol) && !['127.0.0.1:8080', 'localhost:8080'].includes(u.host); } catch (e) { /* relative */ }
    if (req.query.redirect === '1' && next) return res.redirect(next); // the actual open redirect
    render(res, {
      title: 'REDIRECT', kicker: '// link redirector · we never check where "there" is',
      body: `<p class="dim">Destination: <b>${esc(next || '(nowhere yet)')}</b></p>
      <p class="dim">Add <code>&redirect=1</code> and it 302s you straight there: <code>/go?next=https://evil.test&redirect=1</code></p>` + (ext
        ? `<div class="flagbox"><span>FLAG #20</span><code>${flag(20)}</code></div>
           <p class="dim">You pointed a trusted lab URL at an external host. In phishing, the victim trusts the lab domain and lands on the attacker's page.</p>`
        : '') });
  });

  // ===== #21 SSTI (EJS) — user input rendered AS a template = server-side RCE =====
  app.all('/preview', (req, res) => {
    const tpl = String((req.body && req.body.tpl) || req.query.tpl || '');
    let out = '', executed = false;
    if (tpl) {
      try { out = ejs.render(tpl, {}, { cache: false }); executed = /<%/.test(tpl) && out !== tpl; } // VULN #21
      catch (e) { out = 'template error: ' + e.message; executed = /<%/.test(tpl); }
    }
    render(res, {
      title: 'PREVIEW', kicker: '// live comment preview · renders your markup as a template',
      body: `<form method="post" action="/preview" class="form">
        <label>template<textarea name="tpl" rows="3" placeholder="try: &lt;%= 7*7 %&gt;">${esc(tpl)}</textarea></label>
        <button class="btn" type="submit">Preview</button>
      </form>` + (tpl ? `<h3 class="h3">output</h3><pre class="term small wrapline">${esc(out)}</pre>` : '') + (executed
        ? `<div class="flagbox"><span>FLAG #21</span><code>${flag(21)}</code></div>
           <p class="dim">Your input ran as server-side code (that is why <code>&lt;%= 7*7 %&gt;</code> became 49). From here, <code>&lt;%= global.process.mainModule.require('child_process').execSync('id') %&gt;</code> is full remote code execution &mdash; the web entry point for the Docker privesc chain.</p>`
        : '') });
  });

  // ===== #22 XXE =====
  app.all('/xml', (req, res) => {
    const xml = String((req.body && req.body.xml) || req.query.xml || '');
    const parsed = xml ? expandEntities(xml, baseDir) : '';
    const flagPath = path.join(baseDir, 'flag_xxe.txt').replace(/\\/g, '/');
    render(res, {
      title: 'XML IMPORT', kicker: '// legacy XML importer · resolves external entities like it is 2003',
      body: `<form method="post" action="/xml" class="form">
        <label>xml<textarea name="xml" rows="5" placeholder="&lt;?xml version=&quot;1.0&quot;?&gt;...">${esc(xml)}</textarea></label>
        <button class="btn" type="submit">Parse</button>
      </form>` + (xml ? `<h3 class="h3">parsed</h3><pre class="term small wrapline">${esc(parsed)}</pre>` : '') + (parsed.includes(flag(22))
        ? `<div class="flagbox"><span>FLAG #22</span><code>${flag(22)}</code></div>
           <p class="dim">Your external entity made the parser read a file off the server's disk. That is XXE; the same trick reaches internal URLs and other files.</p>`
        : `<p class="dim">Payload shape: <code>&lt;!DOCTYPE r [&lt;!ENTITY x SYSTEM "file://${esc(flagPath)}"&gt;]&gt;&lt;r&gt;&amp;x;&lt;/r&gt;</code></p>`) });
  });

  // ===== #23 CORS misconfiguration =====
  app.get('/api/userinfo', (req, res) => {
    const origin = req.headers.origin;
    if (origin) { res.set('Access-Control-Allow-Origin', origin); res.set('Access-Control-Allow-Credentials', 'true'); } // VULN #23
    const me = req.user ? db.prepare('SELECT id, username, role, email FROM users WHERE id = ?').get(req.user.sub) : null;
    const foreign = origin && !LAB.includes(origin);
    res.json(Object.assign({ user: me || 'anonymous' }, foreign ? { note: 'this response is readable cross-origin', flag: flag(23) } : {}));
  });

  // ===== #24 Insecure deserialization -> prototype pollution =====
  app.get('/prefs', (req, res) => {
    let raw = {};
    try { raw = JSON.parse(Buffer.from(String(req.cookies.prefs || ''), 'base64').toString('utf8')); } catch (e) { /* no/invalid cookie */ }
    merge({}, raw); // VULN #24: merging attacker JSON can reach Object.prototype
    const polluted = ({}).isAdmin === true;
    let flagHtml = '';
    if (polluted) { flagHtml = `<div class="flagbox"><span>FLAG #24</span><code>${flag(24)}</code></div>`; delete Object.prototype.isAdmin; }
    render(res, {
      title: 'PREFS', kicker: '// preferences · we deserialize your cookie and merge it, trustingly',
      body: `<p class="dim">Your <code>prefs</code> cookie is base64-encoded JSON. We decode it and merge it into our settings with a naive recursive merge.</p>
      <p class="dim">Set the <code>prefs</code> cookie to base64 of <code>{"__proto__":{"isAdmin":true}}</code> and reload this page.</p>` + flagHtml });
  });

  // ===== #26 Local file inclusion =====
  const pagesDir = path.join(baseDir, 'pages');
  fs.mkdirSync(pagesDir, { recursive: true });
  if (!fs.existsSync(path.join(pagesDir, 'about.txt'))) fs.writeFileSync(path.join(pagesDir, 'about.txt'), 'About Null & Void Labs: we secure nothing, beautifully.\n');
  if (!fs.existsSync(path.join(pagesDir, 'contact.txt'))) fs.writeFileSync(path.join(pagesDir, 'contact.txt'), 'Contact: shout politely into the void.\n');
  fs.writeFileSync(path.join(baseDir, 'flag_lfi.txt'), flag(26) + '\n');
  app.get('/view', (req, res) => {
    const page = String(req.query.page || 'about');
    let content = '';
    try { content = fs.readFileSync(path.join(pagesDir, page), 'utf8').slice(0, 4000); } // VULN #26: name joined onto path, no sanitization
    catch (e) { content = 'could not load page: ' + (e.code || e.message); }
    const got = content.includes(flag(26));
    render(res, {
      title: 'KNOWLEDGE BASE', kicker: '// help pages · loaded straight off disk by name',
      body: `<form method="get" action="/view" class="form inline"><input name="page" value="${esc(page)}"><button class="btn" type="submit">Load page</button></form>
      <h3 class="h3">${esc(page)}</h3><pre class="term small wrapline">${esc(content)}</pre>` + (got
        ? `<div class="flagbox"><span>FLAG #26</span><code>${flag(26)}</code></div><p class="dim">You climbed out of the pages folder with <code>../</code> and included a file that was never meant to be served. That is LFI.</p>`
        : `<p class="dim">Known pages: about, contact. The loader joins your value straight onto the folder path &mdash; try <code>?page=../flag_lfi.txt</code>.</p>`) });
  });

  // ===== #27 Weak password reset (predictable token) =====
  const resetToken = (u) => crypto.createHash('sha1').update(String(u)).digest('hex').slice(0, 10); // VULN #27: derived only from the public username, no secret/randomness/expiry
  app.get('/reset', (req, res) => {
    const user = String(req.query.user || ''), token = String(req.query.token || ''), pw = String(req.query.password || '');
    let body = `<form method="get" action="/reset" class="form">
      <label>operative handle<input name="user" value="${esc(user)}"></label>
      <label>reset token<input name="token" value="${esc(token)}"></label>
      <label>new passphrase<input name="password" value="${esc(pw)}"></label>
      <button class="btn" type="submit">Reset passphrase</button></form>`;
    if (user && !token) {
      body += `<p class="dim">A reset link was "emailed" to ${esc(user)}. The token is <code>sha1(handle)[:10]</code> &mdash; no secret, no expiry. A problem for exactly nobody, except us.</p>`;
    } else if (user && token) {
      if (token === resetToken(user)) {
        body += `<div class="alert ok">Token accepted. Passphrase for ${esc(user)} reset.</div>
        <div class="flagbox"><span>FLAG #27</span><code>${flag(27)}</code></div>
        <p class="dim">You derived another operative's reset token from public info alone. Reset tokens must be random, secret and expiring.</p>`;
      } else {
        body += `<div class="alert">Bad token for ${esc(user)}. (It is sha1 of the handle, first 10 hex.)</div>`;
      }
    }
    render(res, { title: 'PASSWORD RESET', kicker: '// account recovery · tokens so predictable they predict themselves', body });
  });

  // ===== #28 Race condition (TOCTOU double-spend) =====
  let coupon = { max: 1, used: 0 };
  app.get('/redeem/reset', (req, res) => { coupon = { max: 1, used: 0 }; render(res, { title: 'COUPON RESET', kicker: '// gift shop', body: '<div class="alert ok">Coupon reset to single-use.</div><p class="dim"><a href="/redeem?code=FREE2077">back to redeem</a></p>' }); });
  app.get('/redeem', async (req, res) => {
    const code = String(req.query.code || '');
    if (code !== 'FREE2077') {
      return render(res, { title: 'REDEEM', kicker: '// gift shop · one-time coupon FREE2077',
        body: `<p class="dim">Redeemed so far: ${coupon.used}/${coupon.max}. The single-use coupon is <code>FREE2077</code>.</p>
        <form method="get" action="/redeem" class="form inline"><input name="code" value="${esc(code)}" placeholder="FREE2077"><button class="btn" type="submit">Redeem</button></form>
        <p class="dim">Capture it by redeeming the single-use coupon more than once. Fire several requests at the same instant &mdash; the check and the update are not atomic. Reset: <code>/redeem/reset</code></p>` });
    }
    if (coupon.used < coupon.max) {
      await new Promise((r) => setTimeout(r, 150)); // VULN #28: the gap between check and update
      coupon.used++;
      const over = coupon.used > coupon.max;
      return render(res, { title: 'REDEEMED', kicker: '// gift shop',
        body: `<div class="alert ok">Coupon redeemed. Total redemptions: ${coupon.used}.</div>` + (over
          ? `<div class="flagbox"><span>FLAG #28</span><code>${flag(28)}</code></div><p class="dim">You redeemed a single-use coupon more than once by racing concurrent requests through the window between the check and the update.</p>`
          : '') });
    }
    return render(res, { title: 'REDEEMED', kicker: '// gift shop', body: `<div class="alert">Coupon already used (${coupon.used}/${coupon.max}). Reset: <code>/redeem/reset</code></div>` });
  });

  // ===== #29 Business-logic flaw (negative quantity) =====
  let wallet = { credits: 50 };
  const PRICES = { sticker: 5, hoodie: 40, root_access: 999999 };
  app.get('/shop/reset', (req, res) => { wallet = { credits: 50 }; render(res, { title: 'SHOP RESET', kicker: '// company store', body: '<div class="alert ok">Wallet reset to 50 credits.</div><p class="dim"><a href="/shop">back to shop</a></p>' }); });
  app.get('/shop', (req, res) => {
    const item = String(req.query.item || ''), qty = req.query.qty !== undefined ? Number(req.query.qty) : undefined;
    let body = `<p class="dim">Wallet: <b>${wallet.credits}</b> credits. Items: sticker (5), hoodie (40), root_access (999999).</p>
    <form method="get" action="/shop" class="form inline"><input name="item" value="${esc(item)}" placeholder="sticker"><input name="qty" value="${qty !== undefined && !Number.isNaN(qty) ? esc(qty) : ''}" placeholder="1"><button class="btn" type="submit">Buy</button></form>`;
    if (item && qty !== undefined && PRICES[item] !== undefined && !Number.isNaN(qty)) {
      const total = PRICES[item] * qty; // VULN #29: no check that qty > 0, so a negative qty refunds credits
      wallet.credits -= total;
      body += `<div class="alert ok">${qty} x ${esc(item)} = ${total} credits. New balance: ${wallet.credits}.</div>`;
      if (item === 'root_access' && qty >= 1 && wallet.credits >= 0) {
        body += `<div class="flagbox"><span>FLAG #29</span><code>${flag(29)}</code></div><p class="dim">You bought the item you could never afford &mdash; by first buying a negative quantity of something cheap, which refunded you into a fortune. Validate quantity and price server-side.</p>`;
      }
    }
    body += `<p class="dim">You start with 50 credits; root_access costs 999999. What happens if you buy <code>-999999</code> stickers? Reset: <code>/shop/reset</code></p>`;
    render(res, { title: 'SHOP', kicker: '// company store · prices firm, quantities flexible', body });
  });

  // ===== #30 GraphQL introspection =====
  app.post('/graphql', (req, res) => {
    const q = String((req.body && (req.body.query || req.body.q)) || '');
    if (/__schema|__type/.test(q)) { // VULN #30: introspection left enabled, leaks a hidden field
      return res.json({ data: { __schema: { queryType: { name: 'Query' }, types: [
        { name: 'Query', fields: [{ name: 'posts', type: '[Post]' }, { name: 'me', type: 'User' }, { name: 'secretFlag', type: 'String' }] },
        { name: 'User', fields: [{ name: 'username', type: 'String' }, { name: 'role', type: 'String' }] },
        { name: 'Post', fields: [{ name: 'title', type: 'String' }] },
      ] } } });
    }
    if (/secretFlag/.test(q)) return res.json({ data: { secretFlag: flag(30) } });
    if (/posts/.test(q)) return res.json({ data: { posts: [{ title: 'Welcome to Null & Void Labs' }] } });
    return res.json({ errors: [{ message: 'unknown field; try introspection: {__schema{types{name fields{name type}}}}' }] });
  });
  app.get('/graphql', (req, res) => render(res, {
    title: 'GRAPHQL', kicker: '// graphql endpoint · introspection left on, naturally',
    body: `<p class="dim">POST a query to <code>/graphql</code>. Introspection is enabled: discover the hidden field, then query it.</p>
    <pre class="term small wrapline">curl -s http://127.0.0.1:8080/graphql -H "content-type: application/json" \\
  --data '{"query":"{ __schema { types { name fields { name type } } } }"}'

curl -s http://127.0.0.1:8080/graphql -H "content-type: application/json" \\
  --data '{"query":"{ secretFlag }"}'</pre>` }));

  // ===== #31 Clickjacking (no X-Frame-Options anywhere) =====
  app.get('/api/clickjack', (req, res) => {
    const framed = String(req.headers['sec-fetch-dest'] || '') === 'iframe'; // proof the response was loaded inside a frame
    res.type('html').send(framed
      ? `<p>framed OK &mdash; no frame protection. FLAG: ${flag(31)}</p>`
      : '<p>load me inside an iframe (a victim\'s browser does this invisibly) to prove no frame protection exists</p>');
  });
  app.get('/labs/clickjack', (req, res) => render(res, {
    title: 'CLICKJACKING', kicker: '// ui redress · we forgot X-Frame-Options, so anyone can frame us',
    body: `<p class="dim">This lab sends no <code>X-Frame-Options</code> and no <code>frame-ancestors</code>, so any site can load its pages in a hidden iframe and trick a victim into clicking. The frame below loads a lab endpoint; because nothing blocks framing, it renders &mdash; and reveals the flag.</p>
    <iframe src="/api/clickjack" style="width:100%;height:70px;border:1px solid var(--line);border-radius:var(--r-sm)"></iframe>
    <p class="dim">Or capture it directly: <code>curl -H "Sec-Fetch-Dest: iframe" http://127.0.0.1:8080/api/clickjack</code></p>` }));

  // ===== #32 SSRF to cloud metadata (IMDS) =====
  // An internal instance-metadata service, reachable only from the server itself. Reach it
  // through the import feature (the SSRF in #14) to steal "cloud" credentials.
  const imds = http.createServer((q, s) => {
    const u = q.url || '';
    if (u === '/latest/meta-data/iam/security-credentials/') { s.writeHead(200); return s.end('nullvoid-role'); }
    if (u.startsWith('/latest/meta-data/iam/security-credentials/')) {
      s.writeHead(200, { 'content-type': 'text/plain' });
      return s.end(`{\n  "Code": "Success",\n  "AccessKeyId": "ASIA4NULLVOID0EXAMPLE",\n  "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/EXAMPLEKEY",\n  "Token": "${flag(32)}"\n}`);
    }
    if (u.startsWith('/latest/meta-data')) { s.writeHead(200); return s.end('ami-id\nhostname\niam/\ninstance-id'); }
    s.writeHead(404); s.end('not found');
  });
  imds.on('error', (e) => console.warn('imds server:', e.code));
  imds.listen(1338, '127.0.0.1');
  ctx.imdsServer = imds;
  app.get('/cloud', (req, res) => render(res, {
    title: 'CLOUD METADATA', kicker: '// we moved to the cloud · the metadata service came along for the ride',
    body: `<p class="dim">Cloud instances expose an internal metadata service at a link-local address that holds the instance's IAM credentials. It is reachable only from the server &mdash; which is exactly what an SSRF is for.</p>
    <p class="dim">Use the <a href="/import">import feature</a> to make the server fetch its own metadata and hand you the role's credentials:</p>
    <pre class="term small wrapline">/api/import?url=http://127.0.0.1:1338/latest/meta-data/iam/security-credentials/nullvoid-role</pre>` }));

  // ===== #33 HTTP request smuggling (CL.TE desync — simulated front-end/back-end pair) =====
  app.all('/smuggle', (req, res) => {
    const raw = String((req.body && req.body.raw) || req.query.raw || '');
    const hasCL = /content-length\s*:/i.test(raw);
    const hasTE = /transfer-encoding\s*:\s*chunked/i.test(raw);
    const smuggled = /\b0\r?\n\r?\n\s*(GET|POST|PUT|HEAD|DELETE)\s+\/\S+\s+HTTP/i.test(raw); // a second request hidden after the chunk terminator
    const ok = hasCL && hasTE && smuggled;
    render(res, {
      title: 'REQUEST SMUGGLING', kicker: '// edge proxy demo · our front-end and back-end disagree about where requests end',
      body: `<p class="dim">This lab emulates a front-end that trusts <code>Content-Length</code> and a back-end that trusts <code>Transfer-Encoding: chunked</code> (a classic CL.TE desync). Paste a raw request that smuggles a second request past the front-end.</p>
      <form method="post" action="/smuggle" class="form"><label>raw request<textarea name="raw" rows="8" placeholder="POST / HTTP/1.1&#10;Host: nullvoid.local&#10;Content-Length: 6&#10;Transfer-Encoding: chunked&#10;&#10;0&#10;&#10;GET /admin HTTP/1.1&#10;X: x">${esc(raw)}</textarea></label><button class="btn" type="submit">Send through the proxy</button></form>` + (raw
        ? `<p class="dim">Front-end saw: ${hasCL ? 'Content-Length' : 'no CL'} ${hasTE ? '+ Transfer-Encoding: chunked' : ''}. Smuggled request detected: ${smuggled ? 'yes' : 'no'}.</p>`
        : '') + (ok
        ? `<div class="flagbox"><span>FLAG #33</span><code>${flag(33)}</code></div><p class="dim">You sent one request that the two servers split differently, so your hidden second request reached the back-end on the same socket. That is request smuggling.</p>`
        : `<p class="dim">Include BOTH <code>Content-Length</code> and <code>Transfer-Encoding: chunked</code>, then after <code>0\\r\\n\\r\\n</code> hide a second request line like <code>GET /admin HTTP/1.1</code>.</p>`) });
  });

  // ===== #34 Web cache poisoning (cache key omits a reflected header) =====
  const cache = new Map();
  app.get('/cached/reset', (req, res) => { cache.clear(); render(res, { title: 'CACHE CLEARED', kicker: '// edge cache', body: '<div class="alert ok">Cache flushed.</div><p class="dim"><a href="/cached">back to cached page</a></p>' }); });
  app.get('/cached', (req, res) => {
    const key = req.path; // VULN #34: key ignores X-Forwarded-Host, which the body reflects
    const hit = cache.get(key);
    if (hit && Date.now() - hit.t < 60000) {
      res.set('X-Cache', 'HIT');
      const poisoned = hit.host && !/^(127\.0\.0\.1|localhost)/i.test(hit.host);
      return res.type('html').send(hit.body + (poisoned ? `\n<!-- poisoned response served from cache · FLAG: ${flag(34)} -->` : ''));
    }
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1:8080');
    const body = `<link rel="canonical" href="http://${esc(host)}/cached">\n<p>Cached landing page. Canonical host: ${esc(host)}</p>`;
    cache.set(key, { t: Date.now(), body, host });
    res.set('X-Cache', 'MISS');
    res.type('html').send(body);
  });

  // ===== #35 Insecure deserialization -> RCE (node-serialize style) =====
  app.all('/session/restore', (req, res) => {
    const blob = String((req.body && req.body.data) || req.query.data || '');
    let out = '', executed = false;
    if (blob) {
      try {
        const hadFunc = /_\$\$ND_FUNC\$\$_/.test(blob);
        const restored = nodeUnserialize(JSON.parse(blob)); // VULN #35: evaluates functions from the blob
        executed = hadFunc;
        out = JSON.stringify(restored, (k, v) => (typeof v === 'function' ? '[Function]' : v));
      } catch (e) { out = 'restore error: ' + e.message; }
    }
    render(res, {
      title: 'SESSION RESTORE', kicker: '// we deserialize your saved session blob · functions included, apparently',
      body: `<form method="post" action="/session/restore" class="form"><label>serialized session<textarea name="data" rows="4" placeholder='{"user":"guest"}'>${esc(blob)}</textarea></label><button class="btn" type="submit">Restore</button></form>` + (blob ? `<h3 class="h3">restored</h3><pre class="term small wrapline">${esc(out)}</pre>` : '') + (executed
        ? `<div class="flagbox"><span>FLAG #35</span><code>${flag(35)}</code></div><p class="dim">The deserializer evaluated a function embedded in your blob. In the real <code>node-serialize</code> bug, a trailing <code>()</code> makes it run on parse: <code>require('child_process').execSync('id')</code> &mdash; full RCE.</p>`
        : `<p class="dim">Payload shape: <code>{"rce":"_$$ND_FUNC$$_function(){return 'pwned'}()"}</code>. The <code>()</code> self-executes the function during deserialization.</p>`) });
  });

  // ===== #36 JWT alg:none confusion =====
  app.get('/api/whoami', (req, res) => {
    const tok = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '') || String(req.cookies.jwt || '');
    if (!tok) return res.json({ error: 'send Authorization: Bearer <jwt>  (this legacy endpoint accepts alg:none)' });
    try {
      const [h, p] = tok.split('.');
      const header = JSON.parse(Buffer.from(h, 'base64url').toString());
      const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
      if (String(header.alg).toLowerCase() === 'none') { // VULN #36: accepts an unsigned token
        const out = { verified: true, alg: 'none', user: payload };
        if (payload.role === 'admin') out.flag = flag(36);
        return res.json(out);
      }
      return res.json({ error: 'this legacy endpoint only understands alg:none' });
    } catch (e) { return res.json({ error: 'bad token' }); }
  });
  app.get('/legacy', (req, res) => render(res, {
    title: 'LEGACY TOKEN CHECK', kicker: '// legacy identity endpoint · still honours alg:none, because migrations are hard',
    body: `<p class="dim">The endpoint <code>/api/whoami</code> decodes a JWT from <code>Authorization: Bearer</code>. A JWT header can claim <code>"alg":"none"</code>, meaning "no signature" &mdash; and this legacy check trusts it.</p>
    <p class="dim">Forge an unsigned admin token (header <code>{"alg":"none","typ":"JWT"}</code>, payload <code>{"sub":1,"role":"admin"}</code>, empty signature) and send it:</p>
    <pre class="term small wrapline">H=$(printf '{"alg":"none","typ":"JWT"}' | base64 | tr '+/' '-_' | tr -d '=')
P=$(printf '{"sub":1,"role":"admin"}' | base64 | tr '+/' '-_' | tr -d '=')
curl -s http://127.0.0.1:8080/api/whoami -H "Authorization: Bearer $H.$P."</pre>` }));
}

module.exports = { mountExtra };
