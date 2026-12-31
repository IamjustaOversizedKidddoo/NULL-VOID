// ============================================================================
//  Access gate — the outer safety wall for deployment.
//
//  NULL//VOID is INTENTIONALLY vulnerable. This gate sits in front of the whole
//  app so that when it is deployed off localhost, only people who hold a shared
//  password (and/or come from an allow-listed IP) can reach it. It is a plain
//  perimeter wall, completely separate from the app's own (deliberately broken)
//  logins, and is signed with a strong key derived from the gate password.
//
//  Enabled when ANY of these env vars are set:
//    GATE_PASSWORD   shared password required at the wall
//    ALLOW_IPS       comma-separated client IPs allowed through (e.g. your office)
//    ACCESS_GATE     set to "true" to force the gate on (IP-only or open)
//  When none are set the gate is OFF, so local `npm start` is unchanged.
// ============================================================================
'use strict';
const crypto = require('crypto');

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function gatePage(msg, next) {
  const n = escapeHtml(next || '/');
  const note = msg ? `<p class="err">${escapeHtml(msg)}</p>` : '';
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NULL//VOID — restricted</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:grid; place-items:center;
    font:15px/1.5 ui-monospace,Menlo,Consolas,monospace; background:#0a0a0f; color:#e8e8ef; }
  .card { width:min(92vw,420px); border:1px solid #26263a; border-radius:14px; padding:30px 28px;
    background:#101017; box-shadow:0 20px 60px rgba(0,0,0,.5); }
  h1 { margin:0 0 4px; font-size:20px; letter-spacing:.04em; }
  .k { color:#ff3b5c; }
  p.lead { color:#9a9ab0; margin:0 0 20px; font-size:13px; }
  label { display:block; font-size:12px; color:#9a9ab0; margin:0 0 6px; }
  input { width:100%; box-sizing:border-box; padding:12px 14px; border:1px solid #2c2c42;
    border-radius:9px; background:#07070c; color:#e8e8ef; font:inherit; }
  button { margin-top:16px; width:100%; padding:12px; border:0; border-radius:9px; cursor:pointer;
    background:#ff3b5c; color:#0a0a0f; font:inherit; font-weight:700; letter-spacing:.03em; }
  .err { color:#ff8095; font-size:13px; margin:0 0 14px; }
  .fine { color:#56566e; font-size:11px; margin-top:18px; }
</style></head><body>
  <form class="card" method="post" action="/__gate">
    <h1>NULL<span class="k">//</span>VOID</h1>
    <p class="lead">Restricted lab. Enter the access password to continue.</p>
    ${note}
    <input type="hidden" name="next" value="${n}">
    <label for="gp">Access password</label>
    <input id="gp" name="gate_password" type="password" autofocus autocomplete="current-password">
    <button type="submit">Enter</button>
    <p class="fine">Authorized testing only. This environment is intentionally vulnerable.</p>
  </form>
</body></html>`;
}

function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = xff || req.socket.remoteAddress || '';
  return ip.replace(/^::ffff:/, '');
}

function accessGate() {
  const PW = process.env.GATE_PASSWORD || '';
  const ALLOW = String(process.env.ALLOW_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const enabled = process.env.ACCESS_GATE === 'true' || !!PW || ALLOW.length > 0;
  // Gate cookie is signed with a strong key derived from the password (NOT the app's weak secret).
  const KEY = crypto.createHash('sha256').update('nv-gate|' + (PW || crypto.randomBytes(16).toString('hex'))).digest();
  const sign = (v) => v + '.' + crypto.createHmac('sha256', KEY).update(v).digest('base64url');
  const valid = (c) => {
    if (!c) return false;
    const i = c.lastIndexOf('.');
    if (i < 1) return false;
    const v = c.slice(0, i), s = c.slice(i + 1);
    let ok = false;
    try { ok = crypto.timingSafeEqual(Buffer.from(s), Buffer.from(crypto.createHmac('sha256', KEY).update(v).digest('base64url'))); } catch (e) { ok = false; }
    return ok && v === 'ok';
  };

  return function gate(req, res, next) {
    if (!enabled) return next();

    if (ALLOW.length) {
      const ip = clientIp(req);
      if (!ALLOW.includes(ip)) return res.status(403).type('html').send(gatePage(`Access denied for ${ip}: not on the allow-list.`, req.originalUrl));
    }
    if (!PW) return next(); // IP-only (or forced-open) gate: the allow-list above is the control

    if (valid(req.cookies && req.cookies.nv_gate)) return next();

    if (req.method === 'POST' && req.path === '/__gate') {
      if (String(req.body.gate_password || '') === PW) {
        res.cookie('nv_gate', sign('ok'), { httpOnly: true, sameSite: 'lax', secure: req.secure, maxAge: 12 * 3600 * 1000 });
        return res.redirect(String(req.body.next || '/'));
      }
      return res.status(401).type('html').send(gatePage('Wrong access password.', req.body.next));
    }
    return res.status(401).type('html').send(gatePage('', req.originalUrl));
  };
}

module.exports = { accessGate };
