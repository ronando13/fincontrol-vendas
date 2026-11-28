// lib/notify.js — avisos de licença por e-mail (Resend)
const k = require('./core');

const DAY = 86400000;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DEFAULTS = { enabled: false, days: [7, 3, 1], notifyExpired: true, adminEmail: '' };

function cleanSettings(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  let days = Array.isArray(r.days) ? r.days : DEFAULTS.days;
  days = [...new Set(days.map(n => parseInt(n, 10)).filter(n => n >= 1 && n <= 365))].sort((a, b) => b - a).slice(0, 5);
  if (!days.length) days = DEFAULTS.days.slice();
  const email = String(r.adminEmail || '').trim().toLowerCase();
  return { enabled: !!r.enabled, days, notifyExpired: r.notifyExpired !== false, adminEmail: EMAIL.test(email) ? email : '' };
}

const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = ms => new Date(ms).toLocaleDateString('pt-BR', { timeZone: 'America/Sao_Paulo' });

async function sendMail(to, subject, html, text) {
  const key = process.env.FC_RESEND_KEY;
  if (!key) throw new Error('FC_RESEND_KEY não configurada no Vercel');
  const from = process.env.FC_MAIL_FROM || 'FinControl <onboarding@resend.dev>';
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from, to: [to], subject, html, text })
  });
  if (!r.ok) throw new Error('Resend ' + r.status + ': ' + (await r.text()).slice(0, 200));
}

// Em qual faixa de aviso a licença está agora? (null = nada a avisar)
function stageOf(u, s, now) {
  const l = u.license || {};
  if (l.lifetime || l.revoked || u.active === false || u.pendingStart || !l.expiresAt) return null;
  const end = Date.parse(l.expiresAt);
  if (!end) return null;
  const left = end - now;
  if (left <= 0) {
    // só avisa expiração recente (evita disparar e-mail sobre licenças vencidas há muito tempo)
    return s.notifyExpired && -left <= 3 * DAY ? { stage: 'expired', daysLeft: 0, end } : null;
  }
  const dl = Math.ceil(left / DAY);
  const t = s.days.slice().sort((a, b) => a - b).find(x => dl <= x);
  return t ? { stage: 'd' + t, daysLeft: dl, end } : null;
}

function userMail(u, st) {
  const when = fmt(st.end);
  const expired = st.stage === 'expired';
  const subject = expired ? 'Sua licença do FinControl expirou' : `Sua licença do FinControl vence em ${st.daysLeft} dia(s)`;
  const line = expired ? `Sua licença expirou em ${when}.` : `Sua licença vence em ${when} (faltam ${st.daysLeft} dia(s)).`;
  const tail = 'Para renovar, entre em contato com o administrador.';
  return {
    subject,
    text: `Olá, ${u.name}!\n\n${line}\n${tail}\n\nFinControl`,
    html: `<p>Olá, ${esc(u.name)}!</p><p>${esc(line)}</p><p>${esc(tail)}</p><p style="color:#64748b">FinControl</p>`
  };
}

function adminMail(items) {
  const label = it => it.st.stage === 'expired' ? 'EXPIROU em ' + fmt(it.st.end) : `vence em ${fmt(it.st.end)} (${it.st.daysLeft} dia(s))`;
  const note = it => it.u.notifyUser ? (it.userOk ? 'usuário avisado' : 'usuário NÃO avisado (falha)') : 'usuário não recebe avisos';
  return {
    subject: `FinControl: ${items.length} licença(s) precisam de atenção`,
    text: items.map(it => `- ${it.u.name} <${it.u.email}>: ${label(it)} — ${note(it)}`).join('\n'),
    html: '<p>Licenças que precisam de atenção:</p><ul>' + items.map(it => `<li><b>${esc(it.u.name)}</b> &lt;${esc(it.u.email)}&gt;: ${esc(label(it))} — <i>${esc(note(it))}</i></li>`).join('') + '</ul>'
  };
}

async function run() {
  const { data } = await k.loadUsers(true);
  const s = cleanSettings(data.settings && data.settings.notify);
  const res = { due: 0, userMails: 0, adminMail: false, errors: [] };
  if (!s.enabled) return Object.assign(res, { skipped: 'Avisos desativados' });
  const to = s.adminEmail || String(process.env.FC_ADMIN_EMAIL || '').trim();
  const now = Date.now(), upd = {}, items = [];

  for (const u of data.users) {
    const st = stageOf(u, s, now);
    if (!st) continue;
    res.due++;
    const p = u.notified && u.notified.exp === u.license.expiresAt ? u.notified : null; // mudou a licença → recomeça
    const rec = { exp: u.license.expiresAt, sent: p ? (p.sent || []).slice() : [], userSent: p ? (p.userSent || []).slice() : [] };
    let userOk = rec.userSent.includes(st.stage);
    if (u.notifyUser && !userOk) {
      try {
        const m = userMail(u, st);
        await sendMail(u.email, m.subject, m.html, m.text);
        rec.userSent.push(st.stage); userOk = true; res.userMails++; upd[u.id] = rec;
      } catch (e) { res.errors.push(u.email + ': ' + e.message); }
    }
    if (!rec.sent.includes(st.stage)) items.push({ u, st, rec, userOk });
  }

  if (items.length) {
    if (!to) res.errors.push('E-mail do administrador não configurado');
    else {
      try {
        const m = adminMail(items);
        await sendMail(to, m.subject, m.html, m.text);
        res.adminMail = true;
        for (const it of items) { it.rec.sent.push(it.st.stage); upd[it.u.id] = it.rec; }
      } catch (e) { res.errors.push('Resumo ao administrador: ' + e.message); }
    }
  }

  if (Object.keys(upd).length) {
    await k.saveUsers(d => { for (const id in upd) { const x = d.users.find(y => y.id === id); if (x) x.notified = upd[id]; } }, 'FinControl: avisos de licença');
  }
  return res;
}

async function test(to) {
  await sendMail(to, 'FinControl: e-mail de teste', '<p>Se você recebeu esta mensagem, o envio de avisos está funcionando.</p>', 'Se você recebeu esta mensagem, o envio de avisos está funcionando.');
}

module.exports = { run, test, cleanSettings, sendMail };
