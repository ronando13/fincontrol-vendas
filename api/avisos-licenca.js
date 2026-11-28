// api/avisos-licenca.js — chamado diariamente pelo Cron do Vercel
const crypto = require('crypto');
const k = require('../lib/core');
const N = require('../lib/notify');

module.exports = k.handler(['GET', 'POST'], async (req) => {
  const secret = process.env.CRON_SECRET || '';
  const got = String(req.headers.authorization || '');
  const want = 'Bearer ' + secret;
  const ok = secret && got.length === want.length && crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want));
  if (!ok) throw new k.HttpError(401, 'Não autorizado');
  return await N.run();
});
