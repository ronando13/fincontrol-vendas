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
  return { token: k.signToken(u), user: k.publicUser(u), mustChange: !!u.mustChange };
});
