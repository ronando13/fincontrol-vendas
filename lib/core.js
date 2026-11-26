// FinControl v2.37 Pro — núcleo compartilhado das funções serverless (Vercel).
// Estrutura no repositório PRIVADO do GitHub:
//   users.json            -> cadastro de usuários, perfis e licenças (senhas só como hash scrypt)
//   db/<id-do-usuario>.json -> banco de dados de cada usuário (criado no primeiro acesso)
//   fincontrol_bd_203.json  -> banco legado (só lido uma vez, na migração; nunca é alterado)
// Variáveis de ambiente: GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO, GITHUB_BRANCH (opcional),
//   SESSION_SECRET (>= 32 caracteres), ADMIN_EMAIL, ADMIN_PASSWORD (>= 8 caracteres; usados só na criação inicial).
const crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

const DAY = 86400000;
const TOKEN_TTL = 12 * 3600 * 1000;
const LEGACY_FILE = 'fincontrol_bd_203.json';

class HttpError extends Error { constructor(status, msg, extra) { super(msg); this.status = status; this.extra = extra; } }
const sleep = ms => new Promise(r => setTimeout(r, ms));
const b64url = b => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = s => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const newId = () => 'u_' + crypto.randomBytes(6).toString('hex');
const legacyId = email => 'u_' + crypto.createHash('sha1').update(email).digest('hex').slice(0, 10);
const lc = s => String(s || '').trim().toLowerCase();

function cfg() {
  const c = {
    token: process.env.GITHUB_TOKEN, owner: process.env.GITHUB_OWNER, repo: process.env.GITHUB_REPO,
    branch: process.env.GITHUB_BRANCH || 'main', secret: process.env.SESSION_SECRET || ''
  };
  if (!c.token) throw new HttpError(500, 'GITHUB_TOKEN não configurado');
  if (!c.owner || !c.repo) throw new HttpError(500, 'GITHUB_OWNER e GITHUB_REPO não configurados');
  if (c.secret.length < 32) throw new HttpError(500, 'SESSION_SECRET não configurado (mínimo 32 caracteres)');
  return c;
}

// ---------- GitHub (API de conteúdo) ----------
const ghHeaders = (c, extra) => Object.assign({ Authorization: 'Bearer ' + c.token, Accept: 'application/vnd.github+json', 'User-Agent': 'fincontrol' }, extra || {});
const ghUrl = (c, path) => `https://api.github.com/repos/${c.owner}/${c.repo}/contents/${path.split('/').map(encodeURIComponent).join('/')}`;

async function ghGet(path) {
  const c = cfg(), url = ghUrl(c, path) + '?ref=' + encodeURIComponent(c.branch);
  const r = await fetch(url, { headers: ghHeaders(c) });
  if (r.status === 404) return null;
  if (!r.ok) throw new HttpError(502, 'Falha ao ler o GitHub (HTTP ' + r.status + ')');
  const j = await r.json();
  let text;
  if (j.encoding === 'base64' && typeof j.content === 'string' && j.content.length) text = Buffer.from(j.content, 'base64').toString('utf8');
  else { // arquivos acima de 1 MB: a API devolve o conteúdo vazio; busca o corpo bruto
    const rr = await fetch(url, { headers: ghHeaders(c, { Accept: 'application/vnd.github.raw+json' }) });
    if (!rr.ok) throw new HttpError(502, 'Falha ao ler o arquivo no GitHub (HTTP ' + rr.status + ')');
    text = await rr.text();
  }
  return { sha: j.sha, text };
}
async function ghPut(path, text, sha, message) {
  const c = cfg();
  const body = { message: String(message || 'FinControl: atualização').slice(0, 200), content: Buffer.from(text, 'utf8').toString('base64'), branch: c.branch };
  if (sha) body.sha = sha;
  const r = await fetch(ghUrl(c, path), { method: 'PUT', headers: ghHeaders(c, { 'Content-Type': 'application/json' }), body: JSON.stringify(body) });
  if (r.status === 409 || r.status === 422) throw new HttpError(409, 'Conflito de gravação: o arquivo mudou. Recarregue e tente de novo.', { conflict: true });
  if (!r.ok) throw new HttpError(502, 'Falha ao gravar no GitHub (HTTP ' + r.status + ')');
  return r.json();
}
async function ghDelete(path, sha, message) {
  const c = cfg();
  const r = await fetch(ghUrl(c, path), { method: 'DELETE', headers: ghHeaders(c, { 'Content-Type': 'application/json' }), body: JSON.stringify({ message, sha, branch: c.branch }) });
  if (!r.ok && r.status !== 404) throw new HttpError(502, 'Falha ao excluir no GitHub (HTTP ' + r.status + ')');
}

// ---------- senhas (scrypt com sal) ----------
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(String(pw), salt, 64);
  return 'scrypt$' + salt.toString('base64') + '$' + h.toString('base64');
}
async function checkPw(pw, stored) {
  try {
    const [alg, s, h] = String(stored || '').split('$');
    if (alg !== 'scrypt') return false;
    const salt = Buffer.from(s, 'base64'), want = Buffer.from(h, 'base64');
    const got = await scrypt(String(pw), salt, want.length);
    return crypto.timingSafeEqual(got, want);
  } catch (e) { return false; }
}
function tempPassword() {
  const a = 'ABCDEFGHJKMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let s = ''; const b = crypto.randomBytes(12);
  for (let i = 0; i < 12; i++) s += a[b[i] % a.length];
  return s;
}

// ---------- sessão (token assinado com HMAC) ----------
function signToken(u) {
  const c = cfg();
  const p = b64url(JSON.stringify({ uid: u.id, tv: u.tv || 1, exp: Date.now() + TOKEN_TTL }));
  return p + '.' + b64url(crypto.createHmac('sha256', c.secret).update(p).digest());
}
function readToken(req) {
  const c = cfg(), h = String(req.headers.authorization || '');
  const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  const [p, s] = t.split('.');
  if (!p || !s) return null;
  const want = crypto.createHmac('sha256', c.secret).update(p).digest();
  const got = fromB64url(s);
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  try { const d = JSON.parse(fromB64url(p).toString('utf8')); return d.exp > Date.now() ? d : null; } catch (e) { return null; }
}

// ---------- licença ----------
function licenseInfo(u) {
  const l = u.license || {};
  if (l.lifetime) return { lifetime: true, expired: false, expiresAt: null, daysLeft: null };
  const exp = l.expiresAt ? Date.parse(l.expiresAt) : 0, now = Date.now();
  return { lifetime: false, expired: !(exp > now), expiresAt: l.expiresAt || null, daysLeft: exp > now ? Math.ceil((exp - now) / DAY) : 0 };
}
// Soma ao saldo restante: nova validade = maior entre agora e a validade atual, mais os dias.
function addDays(u, days) {
  u.license = u.license || {};
  if (u.license.lifetime) return;
  const cur = u.license.expiresAt ? Date.parse(u.license.expiresAt) : 0;
  u.license.expiresAt = new Date(Math.max(Date.now(), cur || 0) + days * DAY).toISOString();
}

// ---------- cadastro de usuários (users.json) ----------
let cache = { at: 0, data: null, sha: null };
async function bootstrap() {
  const adminEmail = lc(process.env.ADMIN_EMAIL), adminPw = process.env.ADMIN_PASSWORD || '';
  if (!adminEmail || adminPw.length < 8) throw new HttpError(500, 'ADMIN_EMAIL e ADMIN_PASSWORD (mínimo 8 caracteres) não configurados');
  let L = null;
  try { const f = await ghGet(LEGACY_FILE); if (f) L = JSON.parse(f.text); } catch (e) { L = null; }
  const legacyUsers = L && Array.isArray(L.users) ? L.users : [];
  const fd = (L && L.financialData) || {};
  const dataOf = email => { const k = Object.keys(fd).find(x => lc(x) === email); return k ? fd[k] : undefined; };
  const now = new Date().toISOString(), users = [], dbs = [];
  const adm = legacyUsers.find(x => lc(x.email) === adminEmail);
  users.push({ id: legacyId(adminEmail), email: adminEmail, name: (adm && adm.name) || 'Administrador', role: 'admin', passHash: await hashPw(adminPw), mustChange: false, active: true, tv: 1, license: { lifetime: true, expiresAt: null }, createdAt: now });
  if (dataOf(adminEmail) !== undefined) dbs.push([users[0], dataOf(adminEmail)]);
  for (const lu of legacyUsers) {
    const email = lc(lu.email);
    if (!email || email === adminEmail) continue;
    const u = { id: legacyId(email), email, name: lu.name || email.split('@')[0], role: 'user', passHash: await hashPw(lu.pass ? String(lu.pass) : tempPassword()), mustChange: true, active: true, tv: 1, license: { lifetime: false, expiresAt: new Date(Date.now() + 7 * DAY).toISOString() }, createdAt: now };
    users.push(u);
    if (dataOf(email) !== undefined) dbs.push([u, dataOf(email)]);
  }
  for (const [u, data] of dbs) {
    try { await ghPut(`db/${u.id}.json`, JSON.stringify({ users: [{ id: u.id, name: u.name, email: u.email }], financialData: { [u.email]: data } }, null, 2), null, 'FinControl: migração do banco legado'); } catch (e) { if (!(e.extra && e.extra.conflict)) throw e; }
  }
  const data = { v: 1, users };
  const res = await ghPut('users.json', JSON.stringify(data, null, 2), null, 'FinControl: criação do cadastro de usuários');
  return { at: Date.now(), data, sha: res.content.sha };
}
async function loadUsers(force) {
  if (!force && cache.data && Date.now() - cache.at < 15000) return cache;
  let f = await ghGet('users.json');
  if (!f) {
    try { cache = await bootstrap(); return cache; } catch (e) { if (!(e.extra && e.extra.conflict)) throw e; f = await ghGet('users.json'); }
  }
  cache = { at: Date.now(), data: JSON.parse(f.text), sha: f.sha };
  return cache;
}
// mutator(data) altera o cadastro e pode devolver um valor; regrava com nova tentativa em caso de conflito.
async function saveUsers(mutator, message) {
  for (let i = 0; i < 3; i++) {
    const c = await loadUsers(true), data = JSON.parse(JSON.stringify(c.data));
    const out = await mutator(data);
    try {
      const res = await ghPut('users.json', JSON.stringify(data, null, 2), c.sha, message || 'FinControl: atualização de usuários');
      cache = { at: Date.now(), data, sha: res.content.sha };
      return out;
    } catch (e) { if (e.extra && e.extra.conflict) { cache.at = 0; continue; } throw e; }
  }
  throw new HttpError(409, 'Cadastro em uso por outra operação. Tente novamente.');
}
const publicUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role, active: u.active !== false, mustChange: !!u.mustChange, createdAt: u.createdAt, license: licenseInfo(u) });

// ---------- autenticação por requisição ----------
async function authenticate(req, opts) {
  opts = opts || {};
  const t = readToken(req);
  if (!t) throw new HttpError(401, 'Sessão inválida ou expirada');
  const { data } = await loadUsers(false);
  const u = data.users.find(x => x.id === t.uid);
  if (!u || u.active === false || (u.tv || 1) !== t.tv) throw new HttpError(401, 'Sessão inválida ou expirada');
  if (opts.admin && u.role !== 'admin') throw new HttpError(403, 'Acesso restrito ao administrador');
  if (opts.license) { const l = licenseInfo(u); if (l.expired) throw new HttpError(402, 'Licença expirada. Entre em contato com o administrador para renovar.', { license: l }); }
  return u;
}

// ---------- utilidades HTTP ----------
function readBody(req) {
  const b = req.body;
  if (!b) return {};
  if (typeof b === 'string') { try { return JSON.parse(b); } catch (e) { throw new HttpError(400, 'Corpo inválido'); } }
  return b;
}
function handler(methods, fn) {
  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    try {
      if (!methods.includes(req.method)) { res.setHeader('Allow', methods.join(', ')); throw new HttpError(405, 'Método não permitido'); }
      const out = await fn(req, res);
      if (out !== undefined && !res.writableEnded) res.status(200).json(out);
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (!(e instanceof HttpError)) console.error(e);
      if (!res.writableEnded) res.status(status).json(Object.assign({ error: e instanceof HttpError ? e.message : 'Erro interno do servidor' }, e.extra && !e.extra.conflict ? e.extra : {}));
    }
  };
}
// Limita tentativas de login por e-mail+IP (memória da instância; reduz força bruta simples).
const fails = new Map();
function throttleCheck(key) { const f = fails.get(key); if (f && f.n >= 5 && Date.now() < f.until) throw new HttpError(429, 'Muitas tentativas. Aguarde um minuto e tente de novo.'); }
function throttleFail(key) { const f = fails.get(key) || { n: 0, until: 0 }; f.n++; f.until = Date.now() + 60000; fails.set(key, f); if (fails.size > 5000) fails.clear(); }
function throttleOk(key) { fails.delete(key); }

module.exports = { HttpError, sleep, lc, newId, cfg, ghGet, ghPut, ghDelete, hashPw, checkPw, tempPassword, signToken, licenseInfo, addDays, loadUsers, saveUsers, publicUser, authenticate, readBody, handler, throttleCheck, throttleFail, throttleOk, DAY };
