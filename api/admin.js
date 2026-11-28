const k = require('../lib/core');
const N = require('../lib/notify');
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DAY = 86400000;

// Soma dias à licença. Usuário que ainda não acessou: os dias ficam guardados (pendingDays)
// e só começam a contar no primeiro login. Caso contrário, conta a partir de agora
// (ou do vencimento, se a licença ainda estiver válida). Licença expirada/revogada NÃO é reaproveitada.
function addDays(u, days) {
  const l = u.license = u.license || {};
  if (l.lifetime) throw new k.HttpError(400, 'A licença já é vitalícia');
  delete l.revoked;
  if (u.pendingStart) { l.pendingDays = (l.pendingDays || 0) + days; l.expiresAt = null; return; }
  const cur = l.expiresAt ? Date.parse(l.expiresAt) : 0;
  l.expiresAt = new Date(Math.max(Date.now(), cur || 0) + days * DAY).toISOString();
}

// Versão pública do usuário: marca licença pendente e (opcional) inclui o tamanho do banco.
function pub(u) {
  const p = k.publicUser(u), l = u.license || {};
  p.notifyUser = !!u.notifyUser;
  if (u.pendingStart && !l.lifetime && l.pendingDays > 0) p.license = Object.assign({}, p.license, { pending: true, pendingDays: l.pendingDays, expired: false });
  return p;
}

// Tamanho (bytes) do banco do usuário no repositório; null se não foi possível obter.
async function dbSize(id) {
  try {
    const f = await k.ghGet(`db/${id}.json`);
    if (!f) return 0;
    if (Number.isFinite(f.size)) return f.size;
    const c = f.content !== undefined ? f.content : (f.data !== undefined ? f.data : f.text);
    if (typeof c === 'string') return f.encoding === 'base64' ? Buffer.from(c, 'base64').length : Buffer.byteLength(c);
    if (c && typeof c === 'object') return Buffer.byteLength(JSON.stringify(c));
  } catch (e) { console.error(e); }
  return null;
}

module.exports = k.handler(['POST'], async (req) => {
  const me = await k.authenticate(req, { admin: true });
  const b = k.readBody(req), act = String(b.action || '');
  const msg = 'FinControl: admin — ' + act;
  const find = (d, id) => { const u = d.users.find(x => x.id === id); if (!u) throw new k.HttpError(404, 'Usuário não encontrado'); return u; };

  if (act === 'list') { const { data } = await k.loadUsers(true); const users = await Promise.all(data.users.map(async x => { const p = pub(x); p.dbSize = await dbSize(x.id); return p; })); return { users, me: me.id }; }

  if (act === 'create') {
    const email = k.lc(b.email), name = String(b.name || '').trim().slice(0, 80);
    if (!EMAIL.test(email)) throw new k.HttpError(400, 'E-mail inválido');
    if (!name) throw new k.HttpError(400, 'Informe o nome');
    const pw = k.tempPassword(), hash = await k.hashPw(pw), days = Math.min(3650, Math.max(1, parseInt(b.days, 10) || 7));
    const u = await k.saveUsers(d => {
      if (d.users.some(x => k.lc(x.email) === email)) throw new k.HttpError(409, 'Já existe um usuário com este e-mail');
      const nu = { id: k.newId(), email, name, role: b.role === 'admin' ? 'admin' : 'user', passHash: hash, mustChange: true, notifyUser: !!b.notifyUser, active: true, tv: 1, license: { lifetime: !!b.lifetime, expiresAt: null }, createdAt: new Date().toISOString() };
      if (!nu.license.lifetime) { nu.pendingStart = true; nu.license.pendingDays = days; }
      d.users.push(nu); return nu;
    }, msg);
    return { user: pub(u), tempPassword: pw };
  }

  if (act === 'update') {
    const u = await k.saveUsers(d => {
      const u = find(d, b.id);
      if (b.name !== undefined) { const n = String(b.name).trim().slice(0, 80); if (!n) throw new k.HttpError(400, 'Nome vazio'); u.name = n; }
      if (b.email !== undefined) { const e = k.lc(b.email); if (!EMAIL.test(e)) throw new k.HttpError(400, 'E-mail inválido'); if (d.users.some(x => x.id !== u.id && k.lc(x.email) === e)) throw new k.HttpError(409, 'Já existe um usuário com este e-mail'); u.email = e; }
      if (b.role !== undefined) { if (u.id === me.id && b.role !== 'admin') throw new k.HttpError(400, 'Você não pode remover o próprio acesso de administrador'); u.role = b.role === 'admin' ? 'admin' : 'user'; }
      if (b.notifyUser !== undefined) u.notifyUser = !!b.notifyUser;
      if (b.active !== undefined) { if (u.id === me.id && !b.active) throw new k.HttpError(400, 'Você não pode bloquear a si mesmo'); u.active = !!b.active; if (!u.active) u.tv = (u.tv || 1) + 1; }
      return u;
    }, msg);
    return { user: pub(u) };
  }

  if (act === 'reset') {
    const pw = k.tempPassword(), hash = await k.hashPw(pw);
    const u = await k.saveUsers(d => { const u = find(d, b.id); u.passHash = hash; u.mustChange = true; u.tv = (u.tv || 1) + 1; return u; }, msg);
    return { user: pub(u), tempPassword: pw };
  }

  if (act === 'license') {
    const kind = String(b.kind || '');
    const u = await k.saveUsers(d => {
      const u = find(d, b.id);
      if (kind === 'add') { const days = parseInt(b.days, 10); if (!(days >= 1 && days <= 3650)) throw new k.HttpError(400, 'Informe de 1 a 3650 dias'); addDays(u, days); }
      else if (kind === 'lifetime') u.license = { lifetime: true, expiresAt: null };
      else if (kind === 'revoke') { if (u.id === me.id) throw new k.HttpError(400, 'Você não pode revogar a própria licença'); u.license = { lifetime: false, expiresAt: new Date(Date.now() - 1000).toISOString(), pendingDays: 0, revoked: true }; }
      else throw new k.HttpError(400, 'Ação de licença inválida');
      return u;
    }, msg);
    return { user: pub(u) };
  }

  if (act === 'delete') {
    if (b.id === me.id) throw new k.HttpError(400, 'Você não pode excluir a si mesmo');
    await k.saveUsers(d => { find(d, b.id); d.users = d.users.filter(x => x.id !== b.id); }, msg);
    try { const f = await k.ghGet(`db/${b.id}.json`); if (f) await k.ghDelete(`db/${b.id}.json`, f.sha, 'FinControl: admin — exclusão do banco do usuário'); } catch (e) { console.error(e); }
    return { ok: true };
  }
  // ---- avisos de licença por e-mail ----
  if (act === 'notifyGet') {
    const { data } = await k.loadUsers(true);
    return { settings: N.cleanSettings(data.settings && data.settings.notify), mailReady: !!process.env.FC_RESEND_KEY, cronReady: !!process.env.CRON_SECRET };
  }
  if (act === 'notifySave') {
    const list = (Array.isArray(b.days) ? b.days : String(b.days || '').split(/[^0-9]+/)).map(n => parseInt(n, 10)).filter(n => n >= 1 && n <= 365);
    if (!list.length) throw new k.HttpError(400, 'Informe os dias de aviso (1 a 365), por exemplo: 7, 3, 1');
    const mail = String(b.adminEmail || '').trim();
    if (mail && !EMAIL.test(k.lc(mail))) throw new k.HttpError(400, 'E-mail do administrador inválido');
    const s = N.cleanSettings({ enabled: b.enabled, days: list, notifyExpired: b.notifyExpired, adminEmail: mail });
    await k.saveUsers(d => { d.settings = d.settings || {}; d.settings.notify = s; }, msg);
    return { settings: s };
  }
  if (act === 'notifyTest') {
    const { data } = await k.loadUsers(true);
    const s = N.cleanSettings(data.settings && data.settings.notify);
    const to = s.adminEmail || String(process.env.FC_ADMIN_EMAIL || '').trim();
    if (!to) throw new k.HttpError(400, 'Salve primeiro o e-mail do administrador');
    try { await N.test(to); } catch (e) { throw new k.HttpError(502, 'Falha ao enviar: ' + e.message); }
    return { ok: true, to };
  }
  if (act === 'notifyRun') return await N.run();
  throw new k.HttpError(400, 'Ação desconhecida');
});
