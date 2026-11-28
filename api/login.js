const k = require('../lib/core');
module.exports = k.handler(['POST'], async (req) => {
  const b = k.readBody(req), email = k.lc(b.email), pw = String(b.password || '');
  if (!email || !pw) throw new k.HttpError(400, 'Informe e-mail e senha');
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const key = ip + '|' + email;
  k.throttleCheck(key);
  const { data } = await k.loadUsers(false);
  const u = data.users.find(x => k.lc(x.email) === email);
  const ok = u ? await k.checkPw(pw, u.passHash) : (await k.checkPw(pw, 'scrypt$AAAA$AAAA'), false);
  if (!ok) { k.throttleFail(key); await k.sleep(700); throw new k.HttpError(401, 'E-mail ou senha incorretos'); }
  if (u.active === false) throw new k.HttpError(403, 'Usuário bloqueado. Entre em contato com o administrador.');
  k.throttleOk(key);
  let user = u;
  if (u.pendingStart) {
    // primeiro acesso: só agora começa a contar os dias da licença
    user = await k.saveUsers(d => {
      const x = d.users.find(y => y.id === u.id);
      if (!x) return u;
      if (x.pendingStart) {
        const l = x.license = x.license || {};
        if (!l.lifetime) l.expiresAt = new Date(Date.now() + (l.pendingDays || 0) * 86400000).toISOString();
        delete l.pendingDays; delete x.pendingStart;
      }
      return x;
    }, 'FinControl: primeiro acesso');
  }
  return { token: k.signToken(user), user: k.publicUser(user), mustChange: !!user.mustChange };
});
