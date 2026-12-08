// Vex CA admin: a tiny password-protected panel that writes one file, data/ca.json, which the landing page reads
// to show the contract address. No dependencies. Listens on 127.0.0.1 only; nginx proxies /admin to it.
//
// Environment:
//   CA_ADMIN_PORT      port on 127.0.0.1 (default 7460)
//   CA_ADMIN_CONFIG    JSON file with {"hash": "<from hash-password.mjs>"} (default /etc/vex-ca-admin.json)
//   CA_DATA_DIR        folder that holds ca.json and ca-history.log (default /var/www/vexvault.xyz/data)
//   CA_ORIGIN          the site's origin; writes from any other Origin are refused (default https://vexvault.xyz)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.CA_ADMIN_PORT || 7460);
const CONFIG = process.env.CA_ADMIN_CONFIG || '/etc/vex-ca-admin.json';
const DATA = process.env.CA_DATA_DIR || '/var/www/vexvault.xyz/data';
const ORIGIN = process.env.CA_ORIGIN || 'https://vexvault.xyz';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SESSION_MS = 8 * 3600 * 1000;
const NETWORKS = { 4663: 'Robinhood Chain', 1: 'Ethereum', 8453: 'Base', 42161: 'Arbitrum', 10: 'Optimism', 56: 'BNB Chain', 137: 'Polygon' };

const sessions = new Map(); // token -> expiry
const fails = new Map(); // ip -> [timestamps]

function checkPassword(pw) {
  const { hash } = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  const [kind, salt, want] = String(hash).split('$');
  if (kind !== 'scrypt' || !salt || !want) throw new Error('bad config hash');
  const got = crypto.scryptSync(String(pw), Buffer.from(salt, 'hex'), 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return crypto.timingSafeEqual(got, Buffer.from(want, 'hex'));
}
function limited(ip) {
  const now = Date.now();
  const list = (fails.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
  fails.set(ip, list);
  return list.length >= 5;
}
function cookieToken(req) {
  const m = /(?:^|;\s*)vexca=([a-f0-9]{64})/.exec(req.headers.cookie || '');
  return m ? m[1] : null;
}
function authed(req) {
  const t = cookieToken(req);
  const exp = t && sessions.get(t);
  if (!exp) return false;
  if (exp < Date.now()) { sessions.delete(t); return false; }
  return true;
}
// writes must come from our own page: same Origin, JSON body, and a header a cross-site form cannot set
function sameSite(req) {
  return req.headers.origin === ORIGIN && req.headers['x-vex-admin'] === '1' && /^application\/json/.test(req.headers['content-type'] || '');
}
function readCa() {
  try { return JSON.parse(fs.readFileSync(path.join(DATA, 'ca.json'), 'utf8')); } catch { return null; }
}
function writeCa(obj) {
  fs.mkdirSync(DATA, { recursive: true });
  const file = path.join(DATA, 'ca.json');
  const tmp = file + '.tmp';
  if (obj) {
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o644 });
    fs.renameSync(tmp, file);
  } else if (fs.existsSync(file)) fs.unlinkSync(file);
  fs.appendFileSync(path.join(DATA, 'ca-history.log'), `${new Date().toISOString()} ${obj ? `${obj.chainId} ${obj.address}` : 'cleared'}\n`);
}
function body(req) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', (c) => { n += c.length; if (n > 4096) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}
const SEC = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow',
};
function send(res, code, type, data, extra = {}) { res.writeHead(code, { 'Content-Type': type, ...SEC, ...extra }); res.end(data); }
const json = (res, code, obj, extra) => send(res, code, 'application/json; charset=utf-8', JSON.stringify(obj), extra);
const STATIC = { '/admin/': ['index.html', 'text/html; charset=utf-8'], '/admin/admin.js': ['admin.js', 'text/javascript; charset=utf-8'], '/admin/admin.css': ['admin.css', 'text/css; charset=utf-8'] };

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = req.headers['x-real-ip'] || req.socket.remoteAddress;
  try {
    if (req.method === 'GET' && url.pathname === '/admin') return send(res, 301, 'text/plain', '', { Location: '/admin/' });
    if (req.method === 'GET' && STATIC[url.pathname]) {
      const [f, type] = STATIC[url.pathname];
      return send(res, 200, type, fs.readFileSync(path.join(HERE, 'public', f)));
    }
    if (req.method === 'GET' && url.pathname === '/admin/api/state') {
      return json(res, 200, { authed: authed(req), ca: authed(req) ? readCa() : null, networks: NETWORKS });
    }
    if (req.method !== 'POST' || !sameSite(req)) return json(res, 404, { error: 'not found' });
    if (url.pathname === '/admin/api/login') {
      if (limited(ip)) return json(res, 429, { error: 'Too many wrong passwords. Wait 15 minutes.' });
      const { password } = await body(req);
      if (!checkPassword(password)) {
        fails.get(ip).push(Date.now());
        return json(res, 401, { error: 'Wrong password.' });
      }
      fails.delete(ip);
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, Date.now() + SESSION_MS);
      return json(res, 200, { ok: true }, { 'Set-Cookie': `vexca=${token}; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MS / 1000}` });
    }
    if (url.pathname === '/admin/api/logout') {
      const t = cookieToken(req); if (t) sessions.delete(t);
      return json(res, 200, { ok: true }, { 'Set-Cookie': 'vexca=; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0' });
    }
    if (!authed(req)) return json(res, 401, { error: 'Log in first.' });
    if (url.pathname === '/admin/api/ca') {
      const b = await body(req);
      if (b.clear === true) { writeCa(null); return json(res, 200, { ok: true, ca: null }); }
      const address = String(b.address || '').trim();
      const chainId = Number(b.chainId);
      if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return json(res, 400, { error: 'That is not an EVM address (0x followed by 40 hex characters).' });
      if (!NETWORKS[chainId]) return json(res, 400, { error: 'Pick one of the listed networks.' });
      const ca = { address, chainId, updated: new Date().toISOString() };
      writeCa(ca);
      return json(res, 200, { ok: true, ca });
    }
    return json(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(e.message);
    return json(res, 400, { error: 'Request refused.' });
  }
}).listen(PORT, '127.0.0.1', () => console.log(`vex ca admin on 127.0.0.1:${PORT}, data in ${DATA}`));
