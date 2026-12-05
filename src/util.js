export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const normalizeEmail = (v) => String(v ?? '').trim().toLowerCase().slice(0, 254);

export const likeEscape = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

export const normalizeIp = (ip) => String(ip || '').trim().replace(/^::ffff:/, '');

// LGPD: de um e-mail não cadastrado guardamos só "f***@dominio"
export function maskEmail(email) {
  const at = email.lastIndexOf('@');
  if (at < 0) return '***';
  return `${email.slice(0, 1)}***${email.slice(at)}`;
}

// Diferença (ms) entre a hora local do fuso e UTC em um instante
function tzOffsetMs(utcMs, timeZone) {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat('en-US', {
      timeZone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    }).formatToParts(new Date(utcMs)).map((p) => [p.type, p.value]),
  );
  const asUtc = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour, +parts.minute, +parts.second);
  return asUtc - Math.floor(utcMs / 1000) * 1000;
}

// Instante (UTC ms) da meia-noite de "AAAA-MM-DD" no fuso informado
export function zonedDayStart(dateStr, timeZone) {
  const guess = Date.parse(`${dateStr}T00:00:00Z`);
  const first = guess - tzOffsetMs(guess, timeZone);
  return guess - tzOffsetMs(first, timeZone);
}

export const nextDay = (dateStr) => new Date(Date.parse(`${dateStr}T00:00:00Z`) + 86_400_000).toISOString().slice(0, 10);
