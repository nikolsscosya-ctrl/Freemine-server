'use strict';
/* ===== FREEMINE ONLINE - servidor =====
   Node 16+, SEM dependencias (WebSocket implementado aqui mesmo).
   - Serve o jogo (pasta ./public) e o WebSocket na mesma porta.
   - Gladiadores 1x1 online: partida rapida (fila) ou sala privada com codigo.
   - O servidor decide: vida, dano, rounds, placar e fim de partida.
   - O cliente so informa posicao e tiros; o servidor valida velocidade,
     cadencia, alcance e se o tiro realmente passou perto do alvo.
   Uso: node server.js   (PORT=3000 por padrao) */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC = path.join(__dirname, 'public');
const WIN = 5;                 // rounds para vencer (igual ao jogo)
const BUY_MS = 12000;          // tempo de loja/preparacao
const END_MS = 3000;           // pausa apos o round
const ROUND_MAX_MS = 150000;   // limite do round
const HP_MAX = 200, CURA_HP = 20, CURA_MAX = 2;
const BOUND = 17.5, VMAX = 5.4 * 1.45; // limite de velocidade (com folga de rede)
const ARMAS = [                // mesma tabela do jogo (0 pistola, 1 soco, 2 UMP)
  { cd: .18, body: 20, head: 200, range: 95 },
  { cd: .30, body: 25, head: 25, range: 3.4, melee: true },
  { cd: .09, body: 12, head: 30, range: 95 }
];
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.css': 'text/css', '.mp3': 'audio/mpeg', '.webmanifest': 'application/manifest+json' };


/* ---------- CONTAS (e-mail + senha) e progresso na nuvem ----------
   Dados em DATA_DIR/contas.json (padrao ./data). Senha: scrypt com sal. Sessao: token aleatorio
   (guardamos so o hash). O progresso e o conjunto de chaves "mf_*" do jogo. */
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'contas.json');
const MAX_BODY = 1.5 * 1024 * 1024, MAX_USERS = 50000;
const SKIP_KEYS = new Set(['mf_login', 'mf_tok', 'mf_gmail', 'mf_gname', 'mf_gtok', 'mf_onl_url', 'mf_uid', 'mf_ban']);
let DB = { users: {} };
try { DB = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); if (!DB.users) DB.users = {}; } catch (e) { /* primeira execucao */ }
const tokIdx = new Map(); // hash do token -> email
for (const em of Object.keys(DB.users)) for (const t of DB.users[em].tokens || []) tokIdx.set(t, em);
let dbTimer = null;
function flushDb() {
  if (dbTimer) { clearTimeout(dbTimer); dbTimer = null; }
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); const tmp = DB_FILE + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(DB)); fs.renameSync(tmp, DB_FILE); }
  catch (e) { console.error('Erro ao salvar contas:', e.message); }
}
function saveDb() { if (!dbTimer) dbTimer = setTimeout(flushDb, 400); }
for (const sg of ['SIGTERM', 'SIGINT']) process.on(sg, () => { flushDb(); process.exit(0); });

const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');
const scrypt = (pw, salt) => new Promise((ok, no) => crypto.scrypt(pw, salt, 32, (e, k) => e ? no(e) : ok(k)));
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const tries = new Map(); // limite de tentativas: chave -> { n, t }
function limited(key, max, ms) { const r = tries.get(key); if (!r || Date.now() - r.t > ms) return false; return r.n >= max; }
function bump(key, ms) { const r = tries.get(key); if (!r || Date.now() - r.t > ms) tries.set(key, { n: 1, t: Date.now() }); else r.n++; }
setInterval(() => { const n = Date.now(); for (const [k, v] of tries) if (n - v.t > 3600000) tries.delete(k); }, 600000).unref();

function cleanData(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return null;
  const out = {}; let n = 0;
  for (const k of Object.keys(d)) {
    if (!/^mf_[A-Za-z0-9_]{1,60}$/.test(k) || SKIP_KEYS.has(k)) continue;
    const v = d[k]; if (typeof v !== 'string' || v.length > 200000) continue;
    if (++n > 600) break; out[k] = v;
  }
  return out;
}
function newToken(user, email) {
  const tok = crypto.randomBytes(32).toString('hex'), h = sha(tok);
  user.tokens = (user.tokens || []).concat(h);
  while (user.tokens.length > 6) tokIdx.delete(user.tokens.shift());
  tokIdx.set(h, email); return tok;
}
function handleApi(req, res, route) {
  const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'POST, OPTIONS', 'cache-control': 'no-store' };
  const send = (code, obj) => { res.writeHead(code, Object.assign({ 'content-type': 'application/json' }, cors)); res.end(JSON.stringify(obj)); };
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
  if (req.method !== 'POST') return send(405, { erro: 'Metodo invalido.' });
  const ip = String((req.headers['x-forwarded-for'] || '').split(',')[0] || req.socket.remoteAddress || '').trim();
  let body = '', size = 0, dead = false;
  req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { dead = true; send(413, { erro: 'Dados grandes demais.' }); req.destroy(); } else body += c; });
  req.on('end', async () => {
    if (dead) return;
    let b; try { b = JSON.parse(body || '{}'); } catch (e) { return send(400, { erro: 'Pedido invalido.' }); }
    try {
      if (route === 'save') {
        const em = tokIdx.get(sha(String(b.token || ''))), user = em && DB.users[em];
        if (!user) return send(401, { erro: 'Sessao expirada. Entre de novo.' });
        const data = cleanData(b.data); if (!data) return send(400, { erro: 'Dados invalidos.' });
        user.data = data; user.upd = Date.now(); saveDb(); return send(200, { ok: true });
      }
      if (route !== 'login' && route !== 'register') return send(404, { erro: 'Nao encontrado.' });
      const email = String(b.email || '').trim().toLowerCase(), senha = String(b.senha || '');
      if (!EMAIL_RE.test(email) || email.length > 120) return send(400, { erro: 'Digite um e-mail valido.' });
      if (senha.length < 6 || senha.length > 100) return send(400, { erro: 'A senha precisa ter de 6 a 100 caracteres.' });
      const kf = 'f|' + ip + '|' + email;
      if (route === 'register') {
        if (limited('r|' + ip, 10, 3600000)) return send(429, { erro: 'Muitas contas criadas. Tente mais tarde.' });
        if (DB.users[email]) return send(409, { erro: 'Esse e-mail ja tem conta. Use Entrar.' });
        if (Object.keys(DB.users).length >= MAX_USERS) return send(503, { erro: 'Servidor cheio.' });
        bump('r|' + ip, 3600000);
        const salt = crypto.randomBytes(16), hash = await scrypt(senha, salt);
        const user = DB.users[email] = { salt: salt.toString('hex'), hash: hash.toString('hex'), tokens: [], data: cleanData(b.data) || {}, criada: Date.now(), upd: Date.now() };
        const token = newToken(user, email); saveDb(); return send(200, { token });
      }
      if (limited(kf, 8, 600000)) return send(429, { erro: 'Muitas tentativas. Espere 10 minutos.' });
      const user = DB.users[email];
      const hash = await scrypt(senha, Buffer.from(user ? user.salt : '00'.repeat(16), 'hex'));
      if (!user || !crypto.timingSafeEqual(hash, Buffer.from(user.hash, 'hex'))) { bump(kf, 600000); return send(401, { erro: 'E-mail ou senha incorretos.' }); }
      tries.delete(kf);
      const token = newToken(user, email); saveDb(); return send(200, { token, data: user.data || {} });
    } catch (e) { console.error('api', e.message); return send(500, { erro: 'Erro no servidor.' }); }
  });
}

/* ---------- HTTP (arquivos do jogo) ---------- */
const server = http.createServer((req, res) => {
  let u = decodeURIComponent((req.url || '/').split('?')[0]);
  if (u.startsWith('/api/')) return handleApi(req, res, u.slice(5));
  if (u === '/health') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('ok'); }
  if (u === '/status') {
    res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
    return res.end(JSON.stringify({ online: clients.size, salas: rooms.size, fila: queue.length }));
  }
  if (u === '/') {
    const f = fs.existsSync(path.join(PUBLIC, 'index.html')) ? 'index.html' : 'Freemine.html';
    u = '/' + f;
  }
  const file = path.normalize(path.join(PUBLIC, u));
  if (!file.startsWith(PUBLIC)) { res.writeHead(403); return res.end(); }
  fs.stat(file, (e, st) => {
    if (e || !st.isFile()) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('Nao encontrado. Coloque o jogo em ./public/Freemine.html'); }
    res.writeHead(200, { 'content-type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream', 'cache-control': 'no-cache' });
    fs.createReadStream(file).pipe(res);
  });
});

/* ---------- WebSocket minimo (RFC 6455) ---------- */
function encode(op, payload) {
  const len = payload.length; let h;
  if (len < 126) h = Buffer.from([0x80 | op, len]);
  else if (len < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 126; h.writeUInt16BE(len, 2); }
  else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 127; h.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([h, payload]);
}
class Conn {
  constructor(socket) {
    this.s = socket; this.buf = Buffer.alloc(0); this.alive = true; this.lastPong = Date.now();
    this.msgs = 0; this.msgT = Date.now(); this.onmessage = null; this.onclose = null; this.closed = false;
    socket.setNoDelay(true);
    socket.on('data', d => this.data(d));
    socket.on('close', () => this.end());
    socket.on('error', () => this.end());
  }
  send(o) { if (this.closed) return; try { this.s.write(encode(1, Buffer.from(JSON.stringify(o)))); } catch (e) { } }
  close(code) { if (this.closed) return; try { const b = Buffer.alloc(2); b.writeUInt16BE(code || 1000); this.s.write(encode(8, b)); this.s.end(); } catch (e) { } this.end(); }
  end() { if (this.closed) return; this.closed = true; try { this.s.destroy(); } catch (e) { } if (this.onclose) this.onclose(); }
  data(d) {
    this.buf = Buffer.concat([this.buf, d]);
    if (this.buf.length > 1 << 20) return this.close(1009);
    for (;;) {
      const b = this.buf; if (b.length < 2) return;
      const fin = !!(b[0] & 0x80), op = b[0] & 15, masked = !!(b[1] & 0x80); let len = b[1] & 127, off = 2;
      if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (b.length < 10) return; len = Number(b.readBigUInt64BE(2)); off = 10; }
      if (len > 65536 || !masked) return this.close(1009);
      if (b.length < off + 4 + len) return;
      const mask = b.slice(off, off + 4), p = Buffer.from(b.slice(off + 4, off + 4 + len));
      for (let i = 0; i < len; i++) p[i] ^= mask[i & 3];
      this.buf = b.slice(off + 4 + len);
      if (op === 8) return this.close(1000);
      if (op === 9) { try { this.s.write(encode(10, p)); } catch (e) { } continue; }
      if (op === 10) { this.lastPong = Date.now(); continue; }
      if (op === 1 && fin) {
        const t = Date.now(); if (t - this.msgT > 1000) { this.msgT = t; this.msgs = 0; }
        if (++this.msgs > 150) continue; // anti-flood
        let m; try { m = JSON.parse(p.toString('utf8')); } catch (e) { continue; }
        if (m && typeof m === 'object' && this.onmessage) this.onmessage(m);
      }
    }
  }
}
server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key || (req.headers.upgrade || '').toLowerCase() !== 'websocket') return socket.destroy();
  const acc = crypto.createHash('sha1').update(key + GUID).digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + acc + '\r\n\r\n');
  newClient(new Conn(socket));
});

/* ---------- jogadores, salas e fila ---------- */
const clients = new Set(), rooms = new Map(), queue = [];
const num = (v, a, b, d) => { v = +v; return Number.isFinite(v) ? Math.max(a, Math.min(b, v)) : d; };
const cleanName = s => String(s || 'JOGADOR').replace(/[^\w \-À-ÿ]/g, '').trim().toUpperCase().slice(0, 12) || 'JOGADOR';
// o mapa e simetrico: o jogador 2 ve o mundo girado 180 graus (x,z -> -x,-z e yaw + PI)
const mir = (idx, p) => idx === 1 ? { x: -p.x, y: p.y, z: -p.z, yaw: p.yaw + Math.PI, pitch: p.pitch } : p;
const code4 = () => { const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let c; do { c = ''; for (let i = 0; i < 4; i++) c += A[Math.floor(Math.random() * A.length)]; } while (rooms.has(c)); return c; };

function newClient(ws) {
  const c = { ws, name: 'JOGADOR', room: null, idx: 0, inQueue: false };
  clients.add(c);
  ws.onclose = () => { clients.delete(c); leaveQueue(c); leaveRoom(c, true); };
  ws.onmessage = m => { try { onMsg(c, m); } catch (e) { console.error('erro msg', e.message); } };
  ws.send({ t: 'hi', v: 1, online: clients.size });
}
function leaveQueue(c) { const i = queue.indexOf(c); if (i >= 0) queue.splice(i, 1); c.inQueue = false; }
function resetPlayer(c, idx) {
  Object.assign(c, { idx, hp: HP_MAX, dead: false, x: 0, y: 0, z: idx ? -13 : 13, yaw: 0, pitch: 0, cr: 0, arma: 1, last: [0, 0, 0], lastSt: 0, curas: 0, ready: false, viol: 0, hits: 0 });
}
function makeRoom(a, b, priv) {
  const r = { code: priv ? code4() : 'Q' + code4().slice(0, 3), p: [a, b], priv, phase: 'wait', round: 0, score: [0, 0], tm: null, t0: 0 };
  while (rooms.has(r.code)) r.code = 'Q' + code4().slice(0, 3);
  rooms.set(r.code, r); return r;
}
function startRoom(r) {
  r.p.forEach((c, i) => { c.room = r; resetPlayer(c, i); });
  r.p.forEach((c, i) => c.ws.send({ t: 'match', idx: i, code: r.code, opp: r.p[1 - i].name, win: WIN, rewards: !r.priv }));
  r.phase = 'wait'; // espera os dois clientes terminarem de carregar ('ready')
  r.tm = setTimeout(() => { if (r.phase === 'wait') beginRound(r); }, 20000);
}
function leaveRoom(c, dropped) {
  const r = c.room; if (!r) return; c.room = null;
  if (r.tm) clearTimeout(r.tm);
  const o = r.p.find(x => x !== c);
  if (o && o.room === r) { o.room = null; o.ws.send({ t: 'left' }); }
  rooms.delete(r.code);
}
function send2(r, f) { r.p.forEach((c, i) => c.ws.send(f(c, i, r.p[1 - i]))); }

/* ---------- fluxo da partida ---------- */
function beginRound(r) {
  clearTimeout(r.tm); r.round++; r.phase = 'buy';
  r.p.forEach((c, i) => { Object.assign(c, { hp: HP_MAX, dead: false, x: 0, y: 0, z: i ? -13 : 13, yaw: 0, cr: 0, curas: 0, last: [0, 0, 0] }); });
  send2(r, c => ({ t: 'ph', ph: 'buy', round: r.round, score: sc(r, c), ms: BUY_MS }));
  send2(r, c => ({ t: 'hp', me: HP_MAX, opp: HP_MAX }));
  r.tm = setTimeout(() => startPlay(r), BUY_MS);
}
function startPlay(r) {
  if (r.phase !== 'buy') return; r.phase = 'play'; r.t0 = Date.now();
  send2(r, c => ({ t: 'ph', ph: 'play', round: r.round, score: sc(r, c) }));
  r.tm = setTimeout(() => timeUp(r), ROUND_MAX_MS);
}
const sc = (r, c) => c.idx === 0 ? [r.score[0], r.score[1]] : [r.score[1], r.score[0]];
function timeUp(r) {
  if (r.phase !== 'play') return;
  const [a, b] = r.p; endRound(r, a.hp === b.hp ? -1 : a.hp > b.hp ? 0 : 1);
}
function endRound(r, w) {
  if (r.phase !== 'play') return; clearTimeout(r.tm); r.phase = 'roundend';
  if (w >= 0) r.score[w]++;
  send2(r, c => ({ t: 're', win: w < 0 ? null : c.idx === w, score: sc(r, c) }));
  r.tm = setTimeout(() => {
    if (r.score[0] >= WIN || r.score[1] >= WIN) {
      r.phase = 'over';
      send2(r, c => ({ t: 'over', win: r.score[c.idx] >= WIN, score: sc(r, c) }));
    } else beginRound(r);
  }, END_MS);
}
function hpMsg(c, o) { return { t: 'hp', me: c.hp, opp: o.hp }; }
function damage(r, sh, tg, dn) {
  tg.hp = Math.max(0, tg.hp - dn); sh.hits++;
  tg.ws.send({ t: 'hp', me: tg.hp, opp: sh.hp, hit: 1 }); sh.ws.send({ t: 'hp', me: sh.hp, opp: tg.hp });
  if (tg.hp <= 0) { tg.dead = true; endRound(r, sh.idx); }
}

/* ---------- mensagens do cliente ---------- */
function onMsg(c, m) {
  switch (m.t) {
    case 'ping': return c.ws.send({ t: 'pong', c: m.c });
    case 'quick': {
      if (c.room || c.inQueue) return; c.name = cleanName(m.name);
      const o = queue.find(q => q !== c && !q.ws.closed);
      if (o) { leaveQueue(o); const r = makeRoom(o, c, false); startRoom(r); }
      else { queue.push(c); c.inQueue = true; c.ws.send({ t: 'wait', q: 1 }); }
      return;
    }
    case 'create': {
      if (c.room || c.inQueue) return; c.name = cleanName(m.name);
      const r = makeRoom(c, null, true); c.room = r; c.idx = 0; c.ws.send({ t: 'wait', code: r.code }); return;
    }
    case 'join': {
      if (c.room || c.inQueue) return; c.name = cleanName(m.name);
      const r = rooms.get(String(m.code || '').toUpperCase().trim());
      if (!r || r.p[1] || !r.priv) return c.ws.send({ t: 'err', m: 'Sala nao encontrada ou cheia.' });
      r.p[1] = c; startRoom(r); return;
    }
    case 'leave': leaveQueue(c); return leaveRoom(c);
  }
  const r = c.room; if (!r || !r.p[1]) return;
  const o = r.p[1 - c.idx];
  if (m.t === 'ready') { c.ready = true; if (r.phase === 'wait' && r.p.every(p => p.ready)) beginRound(r); return; }
  if (m.t === 'st') return onState(r, c, o, m);
  if (m.t === 'shot') return onShot(r, c, o, m);
  if (m.t === 'melee') return onMelee(r, c, o, m);
  if (m.t === 'heal') {
    if (r.phase !== 'play' && r.phase !== 'buy') return;
    if (c.dead || c.curas >= CURA_MAX || c.hp >= HP_MAX) return;
    c.curas++; c.hp = Math.min(HP_MAX, c.hp + CURA_HP);
    c.ws.send(hpMsg(c, o)); o.ws.send(hpMsg(o, c)); return;
  }
}
function onState(r, c, o, m) {
  const t = Date.now(), dt = Math.max(.01, Math.min(.5, (t - (c.lastSt || t - 50)) / 1000)); c.lastSt = t;
  let p = { x: num(m.x, -50, 50, c.x), y: num(m.y, -1, 70, 0), z: num(m.z, -50, 50, c.z), yaw: num(m.yaw, -1e4, 1e4, c.yaw), pitch: num(m.pitch, -3, 3, 0) };
  // converte para o mundo do servidor (jogador 2 espelhado)
  const w = mir(c.idx, p);
  if (r.phase === 'play' && !c.dead) {
    const d = Math.hypot(w.x - c.x, w.z - c.z);
    if (d > VMAX * dt + 1.2 || Math.abs(w.x) > BOUND + 1 || Math.abs(w.z) > BOUND + 1 || w.y > 3) {
      if (++c.viol > 40) { c.ws.send({ t: 'err', m: 'Movimento invalido.' }); return c.ws.close(1008); }
      return; // ignora a posicao suspeita (o oponente nao ve o salto)
    }
    c.viol = Math.max(0, c.viol - .25);
  }
  c.x = w.x; c.y = w.y; c.z = w.z; c.yaw = w.yaw; c.pitch = w.pitch; c.cr = m.cr ? 1 : 0;
  c.arma = (m.arma | 0) >= 0 && (m.arma | 0) <= 2 ? m.arma | 0 : 1;
  const out = mir(o.idx, { x: c.x, y: c.y, z: c.z, yaw: c.yaw, pitch: c.pitch });
  o.ws.send({ t: 'o', x: +out.x.toFixed(2), y: +out.y.toFixed(2), z: +out.z.toFixed(2), yaw: +out.yaw.toFixed(3), pitch: +out.pitch.toFixed(2), cr: c.cr, arma: c.arma, dead: c.dead ? 1 : 0 });
}
function cdOK(c, a) { const t = Date.now(); if (t - c.last[a] < ARMAS[a].cd * 1000 * .7) return false; c.last[a] = t; return true; }
function onShot(r, c, o, m) {
  if (r.phase !== 'play' || c.dead) return;
  const a = m.arma | 0; if (a !== 0 && a !== 2) return;
  if (!cdOK(c, a)) return;
  const wo = mir(c.idx, { x: num(m.ox, -60, 60, 0), y: num(m.oy, -1, 80, 1.5), z: num(m.oz, -60, 60, 0), yaw: 0, pitch: 0 });
  const we = mir(c.idx, { x: num(m.ex, -120, 120, 0), y: num(m.ey, -5, 90, 1), z: num(m.ez, -120, 120, 0), yaw: 0, pitch: 0 });
  // tracer para o oponente (no mundo dele)
  const po = mir(o.idx, wo), pe = mir(o.idx, we);
  o.ws.send({ t: 'shot', a, ox: po.x, oy: po.y, oz: po.z, ex: pe.x, ey: pe.y, ez: pe.z });
  if (!m.hit || o.dead) return;
  // validacoes do acerto
  if (Math.hypot(wo.x - c.x, wo.z - c.z) > 3) return;              // origem longe do atirador
  if (Math.hypot(we.x - wo.x, we.z - wo.z, we.y - wo.y) > ARMAS[a].range) return; // alcance
  if (Math.hypot(we.x - o.x, we.z - o.z) > 1.4) return;            // ponto do tiro longe do alvo (folga p/ lag)
  const dy = we.y - o.y; if (dy < -.4 || dy > 2.3) return;
  const head = dy > 1.5;
  damage(r, c, o, head ? ARMAS[a].head : ARMAS[a].body);
}
function onMelee(r, c, o) {
  if (r.phase !== 'play' || c.dead || o.dead) return;
  if (!cdOK(c, 1)) return;
  const dx = o.x - c.x, dz = o.z - c.z, d = Math.hypot(dx, dz);
  if (d > ARMAS[1].range) return;
  const fx = -Math.sin(c.yaw), fz = -Math.cos(c.yaw);
  if ((dx * fx + dz * fz) / Math.max(d, .01) < .2) return;
  damage(r, c, o, ARMAS[1].body);
}

/* ---------- batimento (derruba conexoes mortas) ---------- */
setInterval(() => {
  const t = Date.now();
  clients.forEach(c => {
    if (t - c.ws.lastPong > 45000) return c.ws.close(1001);
    try { c.ws.s.write(encode(9, Buffer.alloc(0))); } catch (e) { }
  });
}, 15000);

server.listen(PORT, HOST, () => {
  const ifs = require('os').networkInterfaces(), ips = [];
  Object.values(ifs).forEach(l => l.forEach(i => { if (i.family === 'IPv4' && !i.internal) ips.push(i.address); }));
  console.log('Freemine Online rodando na porta ' + PORT);
  console.log('  neste aparelho : http://localhost:' + PORT);
  ips.forEach(ip => console.log('  mesma rede Wi-Fi: http://' + ip + ':' + PORT));
});
