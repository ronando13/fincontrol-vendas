const k = require('../lib/core');
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

module.exports = k.handler(['POST'], async (req) => {
  const me = await k.authenticate(req, { admin: true });
  const b = k.readBody(req), act = String(b.action || '');
  const msg = 'FinControl: admin — ' + act;
  const find = (d, id) => { const u = d.users.find(x => x.id === id); if (!u) throw new k.HttpError(404, 'Usuário não encontrado'); return u; };

  if (act === 'list') { const { data } = await k.loadUsers(true); return { users: data.users.map(k.publicUser), me: me.id }; }

  if (act === 'create') {
    const email = k.lc(b.email), name = String(b.name || '').trim().slice(0, 80);
    if (!EMAIL.test(email)) throw new k.HttpError(400, 'E-mail inválido');
    if (!name) throw new k.HttpError(400, 'Informe o nome');
    const pw = k.tempPassword(), hash = await k.hashPw(pw), days = Math.min(3650, Math.max(1, parseInt(b.days, 10) || 7));
    const u = await k.saveUsers(d => {
      if (d.users.some(x => k.lc(x.email) === email)) throw new k.HttpError(409, 'Já existe um usuário com este e-mail');
      const nu = { id: k.newId(), email, name, role: b.role === 'admin' ? 'admin' : 'user', passHash: hash, mustChange: true, active: true, tv: 1, license: { lifetime: !!b.lifetime, expiresAt: null }, createdAt: new Date().toISOString() };
      if (!nu.license.lifetime) k.addDays(nu, days);
      d.users.push(nu); return nu;
    }, msg);
    return { user: k.publicUser(u), tempPassword: pw };
  }

  if (act === 'update') {
    const u = await k.saveUsers(d => {
      const u = find(d, b.id);
      if (b.name !== undefined) { const n = String(b.name).trim().slice(0, 80); if (!n) throw new k.HttpError(400, 'Nome vazio'); u.name = n; }
      if (b.email !== undefined) { const e = k.lc(b.email); if (!EMAIL.test(e)) throw new k.HttpError(400, 'E-mail inválido'); if (d.users.some(x => x.id !== u.id && k.lc(x.email) === e)) throw new k.HttpError(409, 'Já existe um usuário com este e-mail'); u.email = e; }
      if (b.role !== undefined) { if (u.id === me.id && b.role !== 'admin') throw new k.HttpError(400, 'Você não pode remover o próprio acesso de administrador'); u.role = b.role === 'admin' ? 'admin' : 'user'; }
      if (b.active !== undefined) { if (u.id === me.id && !b.active) throw new k.HttpError(400, 'Você não pode bloquear a si mesmo'); u.active = !!b.active; if (!u.active) u.tv = (u.tv || 1) + 1; }
      return u;
    }, msg);
    return { user: k.publicUser(u) };
  }

  if (act === 'reset') {
    const pw = k.tempPassword(), hash = await k.hashPw(pw);
    const u = await k.saveUsers(d => { const u = find(d, b.id); u.passHash = hash; u.mustChange = true; u.tv = (u.tv || 1) + 1; return u; }, msg);
    return { user: k.publicUser(u), tempPassword: pw };
  }

  if (act === 'license') {
    const kind = String(b.kind || '');
    const u = await k.saveUsers(d => {
      const u = find(d, b.id);
      if (kind === 'add') { const days = parseInt(b.days, 10); if (!(days >= 1 && days <= 3650)) throw new k.HttpError(400, 'Informe de 1 a 3650 dias'); k.addDays(u, days); }
      else if (kind === 'lifetime') u.license = { lifetime: true, expiresAt: null };
      else if (kind === 'revoke') { if (u.id === me.id) throw new k.HttpError(400, 'Você não pode revogar a própria licença'); u.license = { lifetime: false, expiresAt: new Date(Date.now() - 1000).toISOString() }; }
      else throw new k.HttpError(400, 'Ação de licença inválida');
      return u;
    }, msg);
    return { user: k.publicUser(u) };
  }

  if (act === 'delete') {
    if (b.id === me.id) throw new k.HttpError(400, 'Você não pode excluir a si mesmo');
    await k.saveUsers(d => { find(d, b.id); d.users = d.users.filter(x => x.id !== b.id); }, msg);
    try { const f = await k.ghGet(`db/${b.id}.json`); if (f) await k.ghDelete(`db/${b.id}.json`, f.sha, 'FinControl: admin — exclusão do banco do usuário'); } catch (e) { console.error(e); }
    return { ok: true };
  }
  throw new k.HttpError(400, 'Ação desconhecida');
});
