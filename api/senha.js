const k = require('../lib/core');
module.exports = k.handler(['POST'], async (req) => {
  const u0 = await k.authenticate(req);
  const b = k.readBody(req), atual = String(b.atual || ''), nova = String(b.nova || '');
  if (nova.length < 8) throw new k.HttpError(400, 'A nova senha deve ter pelo menos 8 caracteres');
  if (nova === atual) throw new k.HttpError(400, 'A nova senha deve ser diferente da atual');
  if (!(await k.checkPw(atual, u0.passHash))) { await k.sleep(700); throw new k.HttpError(401, 'Senha atual incorreta'); }
  const hash = await k.hashPw(nova);
  const u = await k.saveUsers(d => { const x = d.users.find(y => y.id === u0.id); if (!x) throw new k.HttpError(404, 'Usuário não encontrado'); x.passHash = hash; x.mustChange = false; x.tv = (x.tv || 1) + 1; return x; }, 'FinControl: troca de senha');
  return { ok: true, token: k.signToken(u) };
});
