import http from 'node:http';
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';

const { PORT = 3000, HOST = '127.0.0.1', DB = 'cyberh.db', NODE_ENV, ALLOW_SIGNUP = 'true', TRUST_PROXY } = process.env;
const PROD = NODE_ENV === 'production', scrypt = promisify(crypto.scrypt), DAY = 864e5;
const db = new DatabaseSync(DB);
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, salt BLOB, hash BLOB);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS data(uid INTEGER, k TEXT, v TEXT, PRIMARY KEY(uid,k));`);

// Static files are compressed once at startup and served from memory.
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript', css: 'text/css', jpg: 'image/jpeg' };
const files = new Map(fs.readdirSync('public').map(name => {
  const raw = fs.readFileSync('public/' + name), ext = name.split('.').pop();
  return ['/' + name, { raw, br: ext !== 'jpg' && zlib.brotliCompressSync(raw), type: TYPES[ext],
    etag: `"${crypto.createHash('sha1').update(raw).digest('base64url')}"` }];
}));

const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
  ...(PROD && { 'Strict-Transport-Security': 'max-age=31536000' })
};
const send = (res, code, body, extra = {}) => {
  res.writeHead(code, { ...HEADERS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra });
  res.end(body === undefined ? '' : JSON.stringify(body));
};
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const cookie = (token, age) => `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${PROD ? '; Secure' : ''}`;
const userOf = req => {
  const token = /(?:^|; )sid=([\w-]+)/.exec(req.headers.cookie || '')?.[1];
  return token && db.prepare('SELECT uid, token FROM sessions WHERE token=? AND expires>?').get(sha(token), Date.now());
};

const hits = new Map(); // login/signup limit: 10 tries per 15 minutes per IP
setInterval(() => { hits.clear(); db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now()); }, 9e5).unref();

async function body(req) {
  let size = 0; const chunks = [];
  for await (const c of req) { if ((size += c.length) > 1e6) throw 413; chunks.push(c); }
  try { return JSON.parse(Buffer.concat(chunks)); } catch { throw 400; }
}
// Reject markup characters and very deep objects before anything is stored.
const safe = (v, d = 0) => d < 6 && (typeof v === 'string' ? v.length <= 60 && !/[<>"'&]/.test(v)
  : typeof v !== 'object' || v === null || Object.entries(v).every(([k, x]) => safe(k, d + 1) && safe(x, d + 1)));
const num = x => typeof x === 'number' && Number.isFinite(x);
const VALID = {
  ch_t: v => Array.isArray(v) && v.length <= 5000 && v.every(t => t && /^\d{4}-\d\d-\d\d$/.test(t.date) && Array.isArray(t.m) && ['rr', 'risk', 'lot', 'hold'].every(k => num(t[k]))),
  ch_g: v => v && ['profit', 'win', 'rr', 'dd', 'risk', 'daily', 'acct'].every(k => num(v[k]) && v[k] > 0),
  ch_l: v => v && Object.values(v).every(l => Array.isArray(l) && l.every(w => w && /^[a-z]+$/.test(w.i) && [4, 6, 12].includes(w.s)))
};

async function api(req, res, path) {
  if (req.method !== 'GET') { // CSRF protection
    let origin; try { origin = new URL(req.headers.origin).host; } catch {}
    if ((req.headers.origin && origin !== req.headers.host) || !req.headers['content-type']?.startsWith('application/json')) return send(res, 403, { error: 'Request blocked' });
  }
  if (req.method === 'POST' && (path === '/api/login' || path === '/api/register')) {
    const ip = (TRUST_PROXY && req.headers['x-forwarded-for']?.split(',').pop().trim()) || req.socket.remoteAddress;
    hits.set(ip, (hits.get(ip) || 0) + 1);
    if (hits.get(ip) > 10) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
    const { email, password } = await body(req) || {};
    if (typeof email !== 'string' || typeof password !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120 || password.length < 10 || password.length > 128)
      return send(res, 400, { error: 'Enter a valid email and a password of 10 to 128 characters.' });
    const mail = email.toLowerCase();
    let user = db.prepare('SELECT * FROM users WHERE email=?').get(mail);
    if (path === '/api/register') {
      if (ALLOW_SIGNUP !== 'true') return send(res, 403, { error: 'Sign-up is closed.' });
      const salt = crypto.randomBytes(16), hash = await scrypt(password, salt, 64);
      const r = db.prepare('INSERT OR IGNORE INTO users(email,salt,hash) VALUES(?,?,?)').run(mail, salt, hash);
      if (!r.changes) return send(res, 400, { error: 'Could not create that account.' });
      user = { id: Number(r.lastInsertRowid) };
    } else {
      const hash = await scrypt(password, user?.salt || 'none', 64);
      if (!user || !crypto.timingSafeEqual(hash, user.hash)) return send(res, 401, { error: 'Email or password is incorrect.' });
    }
    const token = crypto.randomBytes(32).toString('base64url');
    db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(token), user.id, Date.now() + 7 * DAY);
    return send(res, 200, { ok: true }, { 'Set-Cookie': cookie(token, 7 * 86400) });
  }
  const me = userOf(req);
  if (!me) return send(res, 401, { error: 'Sign in first.' });
  if (req.method === 'POST' && path === '/api/logout') {
    db.prepare('DELETE FROM sessions WHERE token=?').run(me.token);
    return send(res, 200, { ok: true }, { 'Set-Cookie': cookie('', 0) });
  }
  if (req.method === 'GET' && path === '/api/data')
    return send(res, 200, Object.fromEntries(db.prepare('SELECT k,v FROM data WHERE uid=?').all(me.uid).map(r => [r.k, JSON.parse(r.v)])));
  const key = path.match(/^\/api\/data\/(ch_[tgl])$/)?.[1];
  if (req.method === 'PUT' && key) {
    const v = await body(req);
    if (!safe(v) || !VALID[key](v)) return send(res, 400, { error: 'Invalid data' });
    db.prepare('INSERT OR REPLACE INTO data VALUES(?,?,?)').run(me.uid, key, JSON.stringify(v));
    return send(res, 200, { ok: true });
  }
  send(res, 404, { error: 'Not found' });
}

http.createServer(async (req, res) => {
  try {
    let path = req.url.split('?')[0];
    if (path.startsWith('/api/')) return await api(req, res, path);
    if (path === '/') { if (!userOf(req)) return send(res, 302, undefined, { Location: '/login.html' }); path = '/index.html'; }
    const f = files.get(path);
    if (!f) return send(res, 404, { error: 'Not found' });
    const head = { ...HEADERS, 'Content-Type': f.type, ETag: f.etag, Vary: 'Accept-Encoding',
      'Cache-Control': path.endsWith('.jpg') ? 'public, max-age=604800' : 'no-cache' };
    if (req.headers['if-none-match'] === f.etag) { res.writeHead(304, head); return res.end(); }
    const br = f.br && /\bbr\b/.test(req.headers['accept-encoding'] || '');
    res.writeHead(200, br ? { ...head, 'Content-Encoding': 'br' } : head);
    res.end(br ? f.br : f.raw);
  } catch (e) {
    if (typeof e !== 'number') console.error(e);
    send(res, typeof e === 'number' ? e : 500, { error: 'Request failed' });
  }
}).listen(PORT, HOST, () => console.log(`CyberH on http://localhost:${PORT}`));
