// Banco de cada usuário: db/<id>.json. Mantém o formato de resposta antigo ({sha, content em base64}).
const k = require('../lib/core');
const MAX = 3.5 * 1024 * 1024;

// O usuário só enxerga e grava o próprio banco; nunca há senhas nem outros usuários dentro dele.
function sanitize(obj, user) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new k.HttpError(400, 'Banco inválido');
  const fd = obj.financialData && typeof obj.financialData === 'object' ? obj.financialData : {};
  const email = user.email;
  let key = Object.keys(fd).find(x => x === email) || Object.keys(fd).find(x => k.lc(x) === k.lc(email));
  if (key === undefined) {
    const keys = Object.keys(fd);
    if (keys.length === 1) key = keys[0];
    else if (keys.length > 1) throw new k.HttpError(400, 'O banco enviado contém dados de outros usuários. Importe o backup de um único usuário.');
  }
  const out = Object.assign({}, obj, { users: [{ id: user.id, name: user.name, email }], financialData: {} });
  if (key !== undefined) out.financialData[email] = fd[key];
  return out;
}

module.exports = k.handler(['GET', 'PUT'], async (req) => {
  const u = await k.authenticate(req, { license: true });
  const path = `db/${u.id}.json`;
  if (req.method === 'GET') {
    let f = await k.ghGet(path);
    if (!f) { // primeiro acesso: cria o banco do usuário
      const fresh = { users: [{ id: u.id, name: u.name, email: u.email }], financialData: {} };
      try { await k.ghPut(path, JSON.stringify(fresh, null, 2), null, 'FinControl: criação do banco do usuário'); } catch (e) { if (!(e.extra && e.extra.conflict)) throw e; }
      f = await k.ghGet(path);
      if (!f) throw new k.HttpError(502, 'Não foi possível criar o banco do usuário');
    }
    let parsed; try { parsed = JSON.parse(f.text); } catch (e) { throw new k.HttpError(500, 'Banco do usuário corrompido'); }
    const clean = sanitize(parsed, u);
    return { sha: f.sha, content: Buffer.from(JSON.stringify(clean), 'utf8').toString('base64'), license: k.licenseInfo(u) };
  }
  const b = k.readBody(req);
  if (!b.content) throw new k.HttpError(400, 'content obrigatório');
  let text; try { text = Buffer.from(String(b.content), 'base64').toString('utf8'); } catch (e) { throw new k.HttpError(400, 'content inválido'); }
  if (text.length > MAX) throw new k.HttpError(413, 'Banco acima do limite permitido');
  let parsed; try { parsed = JSON.parse(text); } catch (e) { throw new k.HttpError(400, 'content não é um JSON válido'); }
  const clean = sanitize(parsed, u);
  return await k.ghPut(path, JSON.stringify(clean, null, 2), b.sha || null, b.message || 'FinControl: atualização automática');
});
