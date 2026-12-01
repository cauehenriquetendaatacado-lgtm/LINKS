'use strict';
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const SENHA = process.env.PAINEL_SENHA;
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TARGET = new URL(process.env.GRAFANA_URL || 'https://painel.ksecurity.com.br');
const G_USER = process.env.GRAFANA_USER || '';
const G_PASS = process.env.GRAFANA_PASS || '';
const SESSION_MS = 12 * 3600 * 1000;
const COOKIE = 'painel_sess';

if (!SENHA) { console.error('Defina a variavel PAINEL_SENHA.'); process.exit(1); }

const HTML = fs.readFileSync(path.join(__dirname, 'public', 'painel.html'));
const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const sign = v => crypto.createHmac('sha256', SECRET).update(v).digest('hex');

function newSession() { const exp = Date.now() + SESSION_MS; return exp + '.' + sign('s' + exp); }
function validSession(tok) {
  if (!tok) return false;
  const [exp, sig] = tok.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const good = sign('s' + exp);
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
}
function cookies(req) {
  const o = {};
  (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return o;
}
const clientIp = req => ((req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '');

// limite de tentativas de login: 5 erros / 15 min por IP
const fails = new Map();
function blocked(ip) { const f = fails.get(ip); return f && f.n >= 5 && Date.now() - f.t < 900000; }
function addFail(ip) { const f = fails.get(ip); if (!f || Date.now() - f.t >= 900000) fails.set(ip, { n: 1, t: Date.now() }); else { f.n++; f.t = Date.now(); } }

function loginPage(msg) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Acesso restrito</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#07142b;color:#e6f1ff;font-family:system-ui,Segoe UI,Arial,sans-serif}
form{width:min(92vw,340px);background:#0d2147;border:1px solid #1d4a8f;border-radius:14px;padding:28px 24px;box-shadow:0 10px 40px #0008}
h1{font-size:1.1rem;margin:0 0 4px}p{margin:0 0 18px;color:#8fb0e0;font-size:.85rem}
input{width:100%;padding:11px 12px;border-radius:8px;border:1px solid #2a5aa8;background:#07142b;color:#fff;font-size:1rem}
button{width:100%;margin-top:12px;padding:11px;border:0;border-radius:8px;background:linear-gradient(#2aa7ff,#1478d4);color:#fff;font-weight:600;font-size:1rem;cursor:pointer}
.e{color:#ff7a9c;font-size:.85rem;margin-top:10px;min-height:1em}
</style></head><body><form method="post" action="/login">
<h1>CT01 · Fiscal Remoto</h1><p>Digite a senha para abrir o painel.</p>
<input type="password" name="senha" placeholder="Senha" autofocus required autocomplete="current-password">
<button type="submit">Entrar</button><div class="e">${msg || ''}</div></form></body></html>`;
}

function readBody(req, max = 1e6) {
  return new Promise((ok, no) => {
    const c = []; let n = 0;
    req.on('data', d => { n += d.length; if (n > max) { no(new Error('grande')); req.destroy(); } else c.push(d); });
    req.on('end', () => ok(Buffer.concat(c)));
    req.on('error', no);
  });
}

// presenca (quem esta com o painel aberto) - em memoria
const clients = new Map();
function presence(req, res, u) {
  const q = u.searchParams, id = q.get('id') || '', now = Date.now();
  if (/^[A-Za-z0-9]{6,40}$/.test(id)) {
    let c = clients.get(id);
    if (q.get('bye') === '1') { if (c) c.bye = true; }
    else {
      if (!c) c = { id, first: now, host: '', name: '' };
      c.name = (q.get('name') || '').slice(0, 30);
      c.view = 'links'; c.ip = clientIp(req); c.last = now; c.bye = false;
      clients.set(id, c);
    }
  }
  const list = [];
  for (const [k, c] of clients) { if (now - c.last > 43200000) { clients.delete(k); continue; } list.push(c); }
  const j = JSON.stringify({ t: now, lan: true, urls: [], clients: list });
  res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(j);
}

// proxy /api/* -> Grafana, injetando o login do servidor
function proxy(req, res) {
  const headers = { host: TARGET.host };
  if (req.headers['content-type']) headers['content-type'] = req.headers['content-type'];
  if (req.headers.accept) headers.accept = req.headers.accept;
  if (G_USER) headers.authorization = 'Basic ' + Buffer.from(G_USER + ':' + G_PASS).toString('base64');
  const lib = TARGET.protocol === 'https:' ? https : http;
  const p = lib.request({ hostname: TARGET.hostname, port: TARGET.port || undefined, path: req.url, method: req.method, headers, timeout: 20000 }, r => {
    const h = { 'Cache-Control': 'no-store' };
    if (r.headers['content-type']) h['Content-Type'] = r.headers['content-type'];
    res.writeHead(r.statusCode, h);
    r.pipe(res);
  });
  p.on('timeout', () => p.destroy(new Error('timeout')));
  p.on('error', e => { if (!res.headersSent) res.writeHead(502); res.end(e.message); });
  req.pipe(p);
}

http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x');
    const p = u.pathname;
    const ip = clientIp(req);

    if (p === '/health') { res.writeHead(200); return res.end('ok'); }

    if (p === '/login' && req.method === 'POST') {
      if (blocked(ip)) { res.writeHead(429, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(loginPage('Muitas tentativas. Aguarde 15 minutos.')); }
      const body = new URLSearchParams((await readBody(req, 5000)).toString());
      const ok = crypto.timingSafeEqual(sha(body.get('senha') || ''), sha(SENHA));
      if (!ok) { addFail(ip); res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(loginPage('Senha incorreta.')); }
      fails.delete(ip);
      res.writeHead(303, {
        'Set-Cookie': `${COOKIE}=${newSession()}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_MS / 1000}`,
        Location: '/'
      });
      return res.end();
    }

    if (p === '/logout') {
      res.writeHead(303, { 'Set-Cookie': `${COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`, Location: '/' });
      return res.end();
    }

    if (!validSession(cookies(req)[COOKIE])) {
      if (p.startsWith('/api/') || p === '/presence') { res.writeHead(401); return res.end('login necessario'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(loginPage());
    }

    if (p === '/' || p === '/painel.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(HTML);
    }
    if (p.startsWith('/api/')) return proxy(req, res);
    if (p === '/presence') return presence(req, res, u);
    res.writeHead(404); res.end();
  } catch (e) {
    if (!res.headersSent) res.writeHead(500);
    res.end('erro');
  }
}).listen(PORT, () => console.log('Painel na porta ' + PORT));
