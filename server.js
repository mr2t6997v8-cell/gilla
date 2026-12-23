// One server for everything: the website, accounts (login) and live matchmaking.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';

const dir = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8080;
// Admins: set an ADMINS environment variable on Render, e.g. 00jacko,friendname
const ADMINS = new Set((process.env.ADMINS || '').toLowerCase().split(',').map((x) => x.trim()).filter(Boolean));
const isAdmin = (n) => ADMINS.has(String(n).toLowerCase());

// ---- storage: memory + file by default; set KV_REST_API_URL / KV_REST_API_TOKEN to use Redis (accounts then survive restarts)
const KV = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const KT = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const mem = new Map();
const FILE = path.join(dir, 'data.json');
try { for (const [k, v] of Object.entries(JSON.parse(fs.readFileSync(FILE, 'utf8')))) mem.set(k, v); } catch {}
const persist = () => { try { fs.writeFileSync(FILE, JSON.stringify(Object.fromEntries(mem))); } catch {} };
const rest = async (cmd) => (await (await fetch(KV, { method: 'POST', headers: { Authorization: 'Bearer ' + KT }, body: JSON.stringify(cmd) })).json()).result;
const kvGet = async (k) => (KV ? rest(['GET', k]) : mem.get(k) ?? null);
const kvSetNew = async (k, v) => { if (KV) return rest(['SETNX', k, v]); if (mem.has(k)) return 0; mem.set(k, v); persist(); return 1; };
const kvSet = async (k, v) => { if (KV) return rest(['SET', k, v, 'EX', 7776000]); mem.set(k, v); persist(); };
const kvDel = async (k) => { if (KV) return rest(['DEL', k]); mem.delete(k); persist(); };

// ---- accounts
const hash = (p, s) => crypto.scryptSync(String(p), s, 32).toString('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
async function session(user) { const token = crypto.randomBytes(24).toString('hex'); await kvSet('s:' + token, user); return { user, token, admin: isAdmin(user) }; }
async function auth(b) {
  const { action, pass, token } = b || {};
  const name = String(b?.user || '').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 16);
  if (action === 'signup') {
    if (name.length < 3 || String(pass || '').length < 6) return [400, { error: 'Username 3+ letters, password 6+ characters' }];
    const salt = crypto.randomBytes(16).toString('hex');
    if (!(await kvSetNew('u:' + name, JSON.stringify({ salt, hash: hash(pass, salt) })))) return [409, { error: 'Username taken' }];
    return [200, await session(name)];
  }
  if (action === 'login') {
    const d = JSON.parse((await kvGet('u:' + name)) || 'null');
    if (!d || !same(hash(pass, d.salt), d.hash)) return [401, { error: 'No account with that name, or wrong password. New here? Press Create account.' }];
    return [200, await session(name)];
  }
  if (action === 'me') { const n = token ? await kvGet('s:' + token) : null; return n ? [200, { user: n, admin: isAdmin(n) }] : [401, { error: 'Session expired' }]; }
  if (action === 'logout') { if (token) await kvDel('s:' + token); return [200, { ok: 1 }]; }
  return [400, { error: 'Bad request' }];
}

// ---- website + login API
// VER changes whenever index.html changes, so tabs with an old version can be told to reload
const PAGE = fs.readFileSync(path.join(dir, 'public', 'index.html'), 'utf8');
const VER = crypto.createHash('sha256').update(PAGE).digest('hex').slice(0, 12);
const HTML = PAGE.replace('__VER__', VER);
const server = http.createServer(async (req, res) => {
  if (req.method === 'POST' && req.url === '/api/auth') {
    let body = ''; for await (const c of req) { body += c; if (body.length > 5000) return res.writeHead(413).end(); }
    let out;
    try { out = await auth(JSON.parse(body || '{}')); } catch { out = [500, { error: 'Server error' }]; }
    res.writeHead(out[0], { 'content-type': 'application/json' }).end(JSON.stringify(out[1]));
  } else if (req.method === 'GET' && (req.url === '/' || req.url.startsWith('/?'))) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }).end(HTML);
  } else if (req.method === 'GET' && req.url === '/version') {
    res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' }).end(VER);
  } else if (req.method === 'GET' && req.url.startsWith('/favicon.png')) {
    try {
      res.writeHead(200, { 'content-type': 'image/png' }).end(fs.readFileSync(path.join(dir, 'public', 'favicon.png')));
    } catch {
      res.writeHead(404).end('Favicon not found');
    }
  } else if (req.method === 'GET' && req.url === '/guineapig.webp') {
    try {
      res.writeHead(200, { 'content-type': 'image/webp', 'cache-control': 'public, max-age=86400' }).end(fs.readFileSync(path.join(dir, 'public', 'guineapig.webp')));
    } catch {
      res.writeHead(404).end('Not found');
    }
  } else if (req.method === 'GET' && req.url === '/gore.mp4') {
    const f = path.join(dir, 'public', 'gore.mp4');
    if (!fs.existsSync(f)) return res.writeHead(404).end('Not found');
    const size = fs.statSync(f).size, m = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range || '');
    const a = m ? +m[1] : 0, b = m && m[2] ? Math.min(+m[2], size - 1) : size - 1;
    if (a > b) return res.writeHead(416, { 'content-range': 'bytes */' + size }).end();
    const head = { 'content-type': 'video/mp4', 'accept-ranges': 'bytes', 'content-length': b - a + 1, 'cache-control': 'public, max-age=86400' };
    if (m) head['content-range'] = `bytes ${a}-${b}/${size}`;
    res.writeHead(m ? 206 : 200, head);
    fs.createReadStream(f, { start: a, end: b }).pipe(res);
  } else res.writeHead(404).end('Not found');
});

// ---- live matchmaking + relay
const wss = new WebSocketServer({ server });
const queues = { duo: [], war: [] };
const send = (w, o) => { if (w && w.readyState === 1) w.send(JSON.stringify(o)); };
const leave = (w) => { for (const k in queues) queues[k] = queues[k].filter((x) => x !== w); };
wss.on('connection', (ws) => {
  ws.on('message', async (raw) => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (d.t === 'queue') {
      if (!queues[d.mode]) return;
      if (d.ver !== VER) return send(ws, d.ver ? { t: 'old' } : { t: 'err', m: 'The game was updated! Refresh this page (Cmd+R or Ctrl+R) and try again.' });
      if (!d.token || (await kvGet('s:' + d.token)) !== d.user) return send(ws, { t: 'err', m: 'Please log in again.' });
      leave(ws);
      ws.user = String(d.user).slice(0, 16);
      ws.admin = isAdmin(ws.user);
      ws.press = false;
      const L = (queues[d.mode] = queues[d.mode].filter((w) => w.readyState === 1));
      L.push(ws);
      if (L.length >= 2) {
        const a = L.shift(), b = L.shift(), seed = Math.floor(Math.random() * 1000);
        a.peer = b; b.peer = a;
        send(a, { t: 'match', mode: d.mode, idx: 0, seed, opp: b.user });
        send(b, { t: 'match', mode: d.mode, idx: 1, seed, opp: a.user });
      } else send(ws, { t: 'q', n: L.length });
    } else if (ws.peer && (d.t === 's' || d.t === 'g' || d.t === 'e')) {
      if (d.t === 'e' && d.k === 'hit' && !(d.d >= 0 && d.d <= (ws.admin ? 999 : 34))) return;
      if (d.t === 'e' && (d.k === 'gore' || d.k === 'press') && !ws.admin) return;
      if (d.t === 'e' && d.k === 'press') ws.press = ws.peer.press = true;
      // grabbing a player only works while an admin's press is in the match
      if (d.t === 'e' && (d.k === 'gb' || (d.k === 'pv' && d.i < 0)) && !ws.press) return;
      send(ws.peer, d);
    }
  });
  ws.on('close', () => { leave(ws); if (ws.peer) { send(ws.peer, { t: 'left' }); ws.peer.peer = null; } });
});
server.listen(PORT, () => console.log('Gilla online on port ' + PORT));
