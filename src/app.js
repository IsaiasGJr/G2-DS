import http from 'node:http';
import { defaultConfig } from './config.js';
import { openDb, tx } from './db.js';
import { createOutboxMailer } from './mailer.js';
import {
  hashPassword, verifyPassword, getDummyHash, sha256, randomToken, TOKEN_PATTERN,
  safeEqual, checkPolicy, DbLimiter,
} from './security.js';
import { EMAIL_PATTERN, normalizeEmail, likeEscape, normalizeIp, maskEmail, zonedDayStart, nextDay } from './util.js';
import * as V from './views.js';

const SECURITY_HEADERS = {
  // RN11 / TS09: nenhum script nem recurso de terceiros; o token não vaza por Referer
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
  // TS19: força HTTPS nos próximos acessos
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

const LOOPBACK = new Set(['127.0.0.1', '::1']);
const MAX_FORM_BYTES = 10_240;
const DAY = 86_400_000;
const RESET_COOKIE = 'rt';
const RESET_PATH = '/redefinir-senha';

export async function createUser(db, { email, name, password, role = 'usuario' }, now = Date.now()) {
  const hash = await hashPassword(password);
  const id = Number(
    db.prepare('INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(normalizeEmail(email), name, hash, role, now).lastInsertRowid,
  );
  db.prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)').run(id, hash, now);
  return id;
}

export function createApp(overrides = {}) {
  const config = defaultConfig(overrides);
  // Item 2: a caixa de e-mail de desenvolvimento nunca sobe em produção
  if (config.devMailbox && process.env.NODE_ENV === 'production') {
    throw new Error('A caixa de e-mail de desenvolvimento não pode ser ligada com NODE_ENV=production.');
  }
  V.setTimeZone(config.timeZone);
  const now = () => config.now();
  const db = openDb(config.dbFile);
  const mailer = config.mailer || createOutboxMailer(db, now);
  const limiter = new DbLimiter(db, now);
  const baseOrigin = new URL(config.baseUrl).origin;
  const trustedProxies = new Set(config.trustedProxies.map(normalizeIp));
  let warnedUntrustedProxy = false;

  // TS14: os logs nunca recebem token nem senha
  const log = (event, fields = {}) =>
    config.logger(JSON.stringify({ ts: new Date(now()).toISOString(), event, ...fields }));
  const audit = (actorId, action, details, ip) =>
    db.prepare('INSERT INTO audit_log (actor_user_id, action, details, ip, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(actorId ?? null, action, details ? JSON.stringify(details) : null, ip ?? null, now());
  const sendMail = (msg) =>
    setImmediate(() => mailer.send(msg).catch((err) => log('email_falhou', { erro: err.message })));

  // ---------- configurações editáveis pelo admin ----------
  const getSetting = (key, fallback) => {
    const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    return row ? Number(row.value) : fallback;
  };
  const setSetting = (key, value) =>
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, String(value));
  const tokenTtlMs = () => getSetting('token_ttl_min', config.tokenTtlMs / 60_000) * 60_000;
  const alertThresholds = () => ({ ip: getSetting('alert_ip_min', 5), email: getSetting('alert_email_min', 4) });

  // ---------- limpeza / retenção (item 10, LGPD) ----------
  function cleanup() {
    const t = now();
    const r = config.retention;
    const deleted = {};
    tx(db, () => {
      deleted.pedidos = db.prepare('DELETE FROM reset_requests WHERE created_at < ?').run(t - r.resetRequestsDays * DAY).changes;
      deleted.sessoes = db.prepare('DELETE FROM sessions WHERE expires_at < ? OR (revoked = 1 AND created_at < ?)')
        .run(t, t - r.sessionsDays * DAY).changes;
      deleted.emails = db.prepare('DELETE FROM outbox WHERE created_at < ?').run(t - r.outboxDays * DAY).changes;
      deleted.auditoria = db.prepare('DELETE FROM audit_log WHERE created_at < ?').run(t - r.auditDays * DAY).changes;
      deleted.tentativas = db.prepare('DELETE FROM rate_events WHERE ts < ?').run(t - DAY).changes;
      deleted.alertas = db.prepare('DELETE FROM alert_tokens WHERE expires_at < ?').run(t).changes;
      // só as últimas N senhas ficam no histórico
      deleted.historico = db.prepare(`DELETE FROM password_history WHERE id NOT IN (
          SELECT id FROM password_history p2 WHERE p2.user_id = password_history.user_id ORDER BY id DESC LIMIT ?)`)
        .run(config.passwordHistory).changes;
    });
    if (Object.values(deleted).some(Boolean)) log('limpeza_retencao', deleted);
    return deleted;
  }
  cleanup();
  const cleanupTimer = setInterval(cleanup, config.cleanupIntervalMs);
  cleanupTimer.unref();

  // ---------- helpers HTTP ----------
  function send(res, status, html) {
    res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
  }
  function redirect(res, location, status = 303) {
    res.writeHead(status, { Location: location });
    res.end();
  }
  function addCookie(res, name, value, maxAgeSec, { path = '/', sameSite = 'Strict' } = {}) {
    const parts = [`${name}=${value}`, `Path=${path}`, 'HttpOnly', `SameSite=${sameSite}`, `Max-Age=${maxAgeSec}`];
    if (config.cookieSecure) parts.push('Secure');
    const prev = res.getHeader('Set-Cookie') || [];
    res.setHeader('Set-Cookie', [...prev, parts.join('; ')]);
  }
  function parseCookies(header = '') {
    const out = {};
    for (const part of header.split(';')) {
      const i = part.indexOf('=');
      if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
    return out;
  }

  // Item 3: o IP real só é lido do X-Forwarded-For quando a conexão vem de um proxy confiável
  function clientIp(req) {
    const remote = normalizeIp(req.socket.remoteAddress);
    const xff = req.headers['x-forwarded-for'];
    if (!xff) return remote;
    if (!trustedProxies.has(remote)) {
      if (!warnedUntrustedProxy) {
        warnedUntrustedProxy = true;
        log('aviso_proxy_nao_confiavel', {
          remote,
          dica: 'Requisições com X-Forwarded-For vindas de um IP fora de TRUSTED_PROXIES. Se há um proxy reverso, configure TRUSTED_PROXIES.',
        });
      }
      return remote;
    }
    // da direita para a esquerda, pula os proxies confiáveis; o primeiro que sobrar é o cliente
    const chain = String(xff).split(',').map((s) => normalizeIp(s)).filter(Boolean);
    for (let i = chain.length - 1; i >= 0; i--) if (!trustedProxies.has(chain[i])) return chain[i];
    return chain[0] || remote;
  }
  function requestProto(req) {
    if (req.socket.encrypted) return 'https';
    const remote = normalizeIp(req.socket.remoteAddress);
    return trustedProxies.has(remote) ? String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim() : 'http';
  }

  // Baixo: formulário grande demais responde 413 em vez de derrubar a conexão
  function readForm(req) {
    return new Promise((resolve, reject) => {
      const fail = (status) => Object.assign(new Error('form'), { status });
      const ct = String(req.headers['content-type'] || '');
      if (!ct.startsWith('application/x-www-form-urlencoded')) {
        req.resume();
        return reject(fail(400));
      }
      const chunks = [];
      let size = 0;
      let tooBig = false;
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_FORM_BYTES) {
          tooBig = true;
          if (size > 1_048_576) req.destroy();
        } else chunks.push(c);
      });
      req.on('end', () => (tooBig ? reject(fail(413)) : resolve(new URLSearchParams(Buffer.concat(chunks).toString('utf8')))));
      req.on('error', reject);
    });
  }

  // ---------- sessões ----------
  function createSession(res, userId, ip, ua) {
    // RN09 / TS11: sempre um ID novo (evita session fixation)
    const sid = randomToken();
    db.prepare('INSERT INTO sessions (id_hash, user_id, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)')
      .run(sha256(sid), userId, now(), now() + config.sessionTtlMs, ip, ua);
    addCookie(res, 'sid', sid, Math.floor(config.sessionTtlMs / 1000));
  }
  function loadSession(sid) {
    if (!sid) return null;
    return db.prepare(`SELECT u.id, u.email, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id
                       WHERE s.id_hash = ? AND s.revoked = 0 AND s.expires_at > ? AND u.locked_at IS NULL`)
      .get(sha256(sid), now()) || null;
  }

  // ---------- token de recuperação ----------
  function lookupToken(token) {
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return { error: 'invalido' };
    const row = db.prepare(`SELECT r.*, u.locked_at FROM reset_requests r JOIN users u ON u.id = r.user_id
                            WHERE r.token_hash = ?`).get(sha256(token));
    if (!row || row.locked_at) return { error: 'invalido' };
    if (row.status === 'expirado') return { error: 'expirado' };
    if (row.status !== 'pendente') return { error: 'invalido' }; // CA2: já utilizado / invalidado
    if (row.expires_at <= now()) {
      db.prepare("UPDATE reset_requests SET status = 'expirado' WHERE id = ? AND status = 'pendente'").run(row.id);
      return { error: 'expirado' }; // CA1
    }
    return { row };
  }
  function tokenBlocked(ip) {
    const { max, windowMs } = config.limits.badToken;
    return limiter.count(`bad-token:${ip}`, windowMs) >= max;
  }
  function tokenFailure(ctx, kind, { clearCookie = false } = {}) {
    if (kind === 'invalido') {
      limiter.add(`bad-token:${ctx.ip}`);
      log('token_invalido', { ip: ctx.ip });
    }
    if (clearCookie) addCookie(ctx.res, RESET_COOKIE, '', 0, { path: RESET_PATH, sameSite: 'Lax' });
    return send(ctx.res, kind === 'expirado' ? 410 : 400, V.resetError(kind));
  }

  // ---------- rotas ----------
  function home(ctx) {
    if (!ctx.user) return redirect(ctx.res, '/login');
    return send(ctx.res, 200, V.home(ctx.user, ctx.url.searchParams.get('senha') === 'alterada', ctx.csrf));
  }

  // Item 11: limita falhas por IP (qualquer conta) e por conta (qualquer IP)
  async function loginPost(ctx) {
    const email = normalizeEmail(ctx.form.get('email'));
    const password = ctx.form.get('password') || '';
    const { loginPerIp: perIp, loginPerAccount: perAcc } = config.limits;
    const ipKey = `login-ip:${ctx.ip}`;
    const accKey = `login-acc:${email}`;
    if (limiter.count(ipKey, perIp.windowMs) >= perIp.max || limiter.count(accKey, perAcc.windowMs) >= perAcc.max) {
      log('login_bloqueado', { ip: ctx.ip });
      return send(ctx.res, 429, V.login(ctx.csrf, { error: 'Muitas tentativas. Aguarde alguns minutos.' }));
    }
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    const ok = await verifyPassword(password, user ? user.password_hash : await getDummyHash());
    if (!user || !ok) {
      limiter.add(ipKey);
      limiter.add(accKey);
      log('login_falhou', { ip: ctx.ip });
      return send(ctx.res, 401, V.login(ctx.csrf, { error: 'E-mail ou senha inválidos.' }));
    }
    if (user.locked_at) {
      log('login_conta_bloqueada', { user_id: user.id, ip: ctx.ip });
      return send(ctx.res, 403, V.login(ctx.csrf, { error: 'Esta conta está bloqueada por segurança. Entre em contato com o suporte.' }));
    }
    if (ctx.cookies.sid) db.prepare('UPDATE sessions SET revoked = 1 WHERE id_hash = ?').run(sha256(ctx.cookies.sid));
    createSession(ctx.res, user.id, ctx.ip, ctx.ua);
    log('login', { user_id: user.id, ip: ctx.ip });
    return redirect(ctx.res, '/');
  }

  function logout(ctx) {
    if (ctx.cookies.sid) db.prepare('UPDATE sessions SET revoked = 1 WHERE id_hash = ?').run(sha256(ctx.cookies.sid));
    addCookie(ctx.res, 'sid', '', 0);
    return redirect(ctx.res, '/login');
  }

  // CA1, CA5, FA01, FA06, RN02-RN05; item 7 (anti-DoS) e item 10 (LGPD)
  function forgotPost(ctx) {
    const email = normalizeEmail(ctx.form.get('email'));
    if (!EMAIL_PATTERN.test(email)) return send(ctx.res, 400, V.forgot(ctx.csrf, 'Informe um e-mail válido.'));

    const t = now();
    const ttl = tokenTtlMs();
    const { perEmail, perIp, cooldownMs } = config.limits;
    const emailHash = sha256(email);
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    // LGPD: e-mail de terceiro (não cadastrado) só é guardado mascarado
    const storedEmail = user ? user.email : maskEmail(email);
    const insert = (status, reason, tokenHash = null) =>
      db.prepare(`INSERT INTO reset_requests (user_id, email, email_hash, token_hash, status, reason, created_at, expires_at, req_ip, req_ua)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(user ? user.id : null, storedEmail, emailHash, tokenHash, status, reason, t, t + ttl, ctx.ip, ctx.ua);

    // Limite por IP: responde 429 (não revela nada sobre o e-mail)
    const ipCount = db.prepare(`SELECT COUNT(*) AS c FROM reset_requests
      WHERE req_ip = ? AND created_at > ? AND status != 'bloqueado'`).get(ctx.ip, t - perIp.windowMs).c;
    if (ipCount >= perIp.max) {
      insert('bloqueado', 'limite_ip');
      log('recuperacao_bloqueada', { motivo: 'limite_ip', ip: ctx.ip });
      return send(ctx.res, 429, V.error('Muitas solicitações', 'Aguarde alguns minutos antes de tentar de novo.'));
    }

    const recent = db.prepare(`SELECT COUNT(*) AS c, MAX(created_at) AS last FROM reset_requests
      WHERE email_hash = ? AND created_at > ? AND status != 'bloqueado'`).get(emailHash, t - perEmail.windowMs);

    // O token é gerado em todos os caminhos para o tempo de resposta ser igual (TS06)
    const token = randomToken();
    const tokenHash = sha256(token);

    let blockReason = null;
    if (!user) {
      insert('sem_cadastro', 'email_nao_cadastrado');
      log('recuperacao_solicitada', { status: 'sem_cadastro', ip: ctx.ip });
    } else {
      if (user.locked_at) blockReason = 'conta_bloqueada';
      else if (user.recovery_blocked_until > t) blockReason = 'bloqueio_admin';
      else if (recent.c >= perEmail.max) blockReason = 'limite_email';
      else if (recent.last && t - recent.last < cooldownMs) blockReason = 'intervalo_minimo';

      if (blockReason) {
        insert('bloqueado', blockReason);
        log('recuperacao_bloqueada', { motivo: blockReason, user_id: user.id, ip: ctx.ip });
      } else {
        // FA07: um pedido novo invalida os links anteriores ainda válidos; só o mais recente funciona.
        // O intervalo mínimo entre e-mails (RN13) e o limite por e-mail (RN05) reduzem o abuso disso.
        const requestId = tx(db, () => {
          db.prepare(`UPDATE reset_requests SET status = 'invalidado', reason = 'novo_pedido'
                      WHERE user_id = ? AND status = 'pendente' AND expires_at > ?`).run(user.id, t);
          return Number(insert('pendente', null, tokenHash).lastInsertRowid);
        });
        log('recuperacao_solicitada', { status: 'pendente', user_id: user.id, request_id: requestId, ip: ctx.ip });
        const minutes = Math.round(ttl / 60_000);
        sendMail({
          to: user.email,
          subject: 'Recuperação de senha',
          text: `Olá, ${user.name}.\n\nRecebemos um pedido para redefinir a senha da sua conta.\n`
            + `Use o link abaixo em até ${minutes} minutos. Ele só funciona uma vez:\n\n`
            + `${config.baseUrl}${RESET_PATH}?token=${token}\n\n`
            + 'Se não foi você, ignore este e-mail. Sua senha continua a mesma.',
        });
      }
    }
    // CA5: mesma resposta para qualquer caso
    return send(ctx.res, 200, V.forgotDone(Math.round(ttl / 60_000)));
  }

  // Item 5: o token sai da URL logo no primeiro acesso e passa a viver num cookie HttpOnly
  function resetGet(ctx) {
    if (tokenBlocked(ctx.ip)) return send(ctx.res, 429, V.resetError('limite'));
    const fromUrl = ctx.url.searchParams.get('token');
    if (fromUrl !== null) {
      const found = lookupToken(fromUrl);
      if (found.error) return tokenFailure(ctx, found.error);
      const maxAge = Math.max(1, Math.ceil((found.row.expires_at - now()) / 1000));
      // SameSite=Lax: o link vem de outro site (o e-mail), e o cookie precisa chegar no redirecionamento
      addCookie(ctx.res, RESET_COOKIE, fromUrl, maxAge, { path: RESET_PATH, sameSite: 'Lax' });
      return redirect(ctx.res, RESET_PATH);
    }
    const token = ctx.cookies[RESET_COOKIE];
    if (!token) return send(ctx.res, 400, V.resetError('invalido'));
    const found = lookupToken(token);
    if (found.error) return tokenFailure(ctx, found.error, { clearCookie: true });
    return send(ctx.res, 200, V.resetForm(ctx.csrf));
  }

  // CA2, CA3, CA4, RN06-RN09, FA04, FA05, TS21
  async function resetPost(ctx) {
    if (tokenBlocked(ctx.ip)) return send(ctx.res, 429, V.resetError('limite'));
    const token = ctx.form.get('token') || ctx.cookies[RESET_COOKIE];
    const found = lookupToken(token);
    if (found.error) return tokenFailure(ctx, found.error, { clearCookie: true });
    const req = found.row;
    const user = db.prepare('SELECT id, email, name FROM users WHERE id = ?').get(req.user_id);

    const password = ctx.form.get('password') ?? '';
    const confirm = ctx.form.get('password_confirm') ?? '';
    const errors = [];
    if (password !== confirm) errors.push('A confirmação não confere com a nova senha.');
    errors.push(...checkPolicy(password, user));
    if (!errors.length) {
      const history = db.prepare('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?')
        .all(req.user_id, config.passwordHistory);
      for (const h of history) {
        if (await verifyPassword(password, h.password_hash)) {
          errors.push('A nova senha não pode ser igual a nenhuma das 3 últimas senhas.');
          break;
        }
      }
    }
    // FA04: o token continua válido para uma nova tentativa
    if (errors.length) return send(ctx.res, 400, V.resetForm(ctx.csrf, errors));

    const newHash = await hashPassword(password);
    const t = now();
    const alertToken = randomToken();
    // TS21: o token é "consumido" de forma atômica; só uma requisição vence
    const claimed = tx(db, () => {
      const r = db.prepare(`UPDATE reset_requests SET status = 'utilizado', used_at = ?, used_ip = ?
                            WHERE id = ? AND status = 'pendente' AND expires_at > ?`).run(t, ctx.ip, req.id, t);
      if (r.changes !== 1) return false;
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, req.user_id);
      db.prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)').run(req.user_id, newHash, t);
      // CA4 / RN08: encerra todas as sessões abertas (outros dispositivos)
      db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0').run(req.user_id);
      // todos os outros links ainda válidos deixam de funcionar
      db.prepare(`UPDATE reset_requests SET status = 'invalidado', reason = 'senha_alterada'
                  WHERE user_id = ? AND status = 'pendente' AND expires_at > ?`).run(req.user_id, t);
      db.prepare('INSERT INTO alert_tokens (user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)')
        .run(req.user_id, sha256(alertToken), t, t + config.alertTokenTtlMs);
      return true;
    });
    if (!claimed) return tokenFailure(ctx, 'invalido', { clearCookie: true });

    addCookie(ctx.res, RESET_COOKIE, '', 0, { path: RESET_PATH, sameSite: 'Lax' });
    // CA3: entra direto no sistema com uma sessão nova
    createSession(ctx.res, req.user_id, ctx.ip, ctx.ua);
    log('senha_redefinida', { user_id: req.user_id, request_id: req.id, ip: ctx.ip });
    audit(req.user_id, 'senha_redefinida', { request_id: req.id }, ctx.ip);

    // Item 9: o aviso traz um link "Não fui eu" que bloqueia a conta na hora
    sendMail({
      to: user.email,
      subject: 'Sua senha foi alterada',
      text: `Olá, ${user.name}.\n\nA senha da sua conta foi alterada em ${V.fmt(t)} (IP ${ctx.ip}).\n`
        + 'Por segurança, todas as outras sessões foram encerradas.\n\n'
        + 'NÃO FOI VOCÊ? Bloqueie sua conta agora pelo link abaixo (vale por 7 dias):\n'
        + `${config.baseUrl}/nao-fui-eu?token=${alertToken}\n`,
    });
    return redirect(ctx.res, '/?senha=alterada');
  }

  // ---------- "Não fui eu" (item 9) ----------
  function lookupAlertToken(token) {
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return null;
    return db.prepare('SELECT * FROM alert_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?')
      .get(sha256(token), now()) || null;
  }
  function notMeGet(ctx) {
    if (tokenBlocked(ctx.ip)) return send(ctx.res, 429, V.resetError('limite'));
    const token = ctx.url.searchParams.get('token');
    if (!lookupAlertToken(token)) return tokenFailure(ctx, 'invalido');
    // GET só mostra a confirmação: leitores de link do e-mail não bloqueiam a conta sozinhos
    return send(ctx.res, 200, V.notMeConfirm(ctx.csrf, token));
  }
  function notMePost(ctx) {
    if (tokenBlocked(ctx.ip)) return send(ctx.res, 429, V.resetError('limite'));
    const row = lookupAlertToken(ctx.form.get('token'));
    if (!row) return tokenFailure(ctx, 'invalido');
    const t = now();
    const locked = tx(db, () => {
      const r = db.prepare('UPDATE alert_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL').run(t, row.id);
      if (r.changes !== 1) return false;
      db.prepare('UPDATE users SET locked_at = ? WHERE id = ?').run(t, row.user_id);
      db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0').run(row.user_id);
      db.prepare(`UPDATE reset_requests SET status = 'invalidado', reason = 'conta_bloqueada'
                  WHERE user_id = ? AND status = 'pendente' AND expires_at > ?`).run(row.user_id, t);
      return true;
    });
    if (!locked) return tokenFailure(ctx, 'invalido');
    log('conta_bloqueada_pelo_usuario', { user_id: row.user_id, ip: ctx.ip });
    audit(row.user_id, 'conta_bloqueada_pelo_usuario', { motivo: 'nao_fui_eu' }, ctx.ip);
    addCookie(ctx.res, 'sid', '', 0);
    return send(ctx.res, 200, V.notMeDone());
  }

  // ---------- administrador (CA6) ----------
  function requireAdmin(ctx) {
    if (!ctx.user) {
      redirect(ctx.res, '/login');
      return false;
    }
    if (ctx.user.role !== 'admin') {
      log('acesso_negado', { user_id: ctx.user.id, path: ctx.url.pathname, ip: ctx.ip });
      audit(ctx.user.id, 'acesso_negado_admin', { path: ctx.url.pathname }, ctx.ip);
      send(ctx.res, 403, V.error('Acesso negado', 'Esta área é restrita a administradores.', { href: '/', text: 'Voltar' }));
      return false;
    }
    return true;
  }

  const pageParam = (params) => Math.max(1, Math.min(100_000, Number.parseInt(params.get('pagina'), 10) || 1));

  function readFilters(params) {
    const pick = (k, max = 254) => String(params.get(k) ?? '').trim().slice(0, max);
    const date = (k) => (/^\d{4}-\d{2}-\d{2}$/.test(pick(k)) && !Number.isNaN(Date.parse(pick(k))) ? pick(k) : '');
    const status = pick('status');
    return { email: pick('email'), ip: pick('ip', 64), status: V.STATUS_LABEL[status] ? status : '', de: date('de'), ate: date('ate') };
  }

  // O token_hash nunca é selecionado para o painel
  function requestQuery(f) {
    const where = [];
    const args = [now()];
    if (f.status) { where.push('status_atual = ?'); args.push(f.status); }
    if (f.email) {
      const e = f.email.toLowerCase();
      // e-mails não cadastrados estão mascarados: a busca exata usa o hash
      where.push("(email LIKE ? ESCAPE '\\' OR email_hash = ?)");
      args.push(`%${likeEscape(e)}%`, sha256(e));
    }
    if (f.ip) { where.push('req_ip = ?'); args.push(f.ip); }
    // Baixo: datas interpretadas no fuso configurado (não mais -03:00 fixo)
    if (f.de) { where.push('created_at >= ?'); args.push(zonedDayStart(f.de, config.timeZone)); }
    if (f.ate) { where.push('created_at < ?'); args.push(zonedDayStart(nextDay(f.ate), config.timeZone)); }
    const sql = `SELECT * FROM (
        SELECT r.id, r.user_id, r.email, r.email_hash, u.name AS user_name, u.role AS user_role, r.created_at, r.expires_at,
               r.used_at, r.req_ip, r.req_ua, r.used_ip, r.reason,
               CASE WHEN r.status = 'pendente' AND r.expires_at <= ? THEN 'expirado' ELSE r.status END AS status_atual
        FROM reset_requests r LEFT JOIN users u ON u.id = r.user_id)
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}`;
    return { sql, args };
  }

  // Item 4: paginação, todos os pedidos acessíveis
  function adminList(ctx) {
    if (!requireAdmin(ctx)) return;
    const filters = readFilters(ctx.url.searchParams);
    const { sql, args } = requestQuery(filters);
    const total = db.prepare(`SELECT COUNT(*) AS c FROM (${sql})`).get(...args).c;
    const size = config.adminPageSize;
    const totalPages = Math.max(1, Math.ceil(total / size));
    const page = Math.min(pageParam(ctx.url.searchParams), totalPages);
    const rows = db.prepare(`${sql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`).all(...args, size, (page - 1) * size);

    const since = now() - 3_600_000;
    const th = alertThresholds();
    const alerts = [
      ...db.prepare(`SELECT 'ip' AS kind, req_ip AS key, COUNT(*) AS c FROM reset_requests WHERE created_at > ?
                     GROUP BY req_ip HAVING c >= ? ORDER BY c DESC LIMIT 10`).all(since, th.ip),
      ...db.prepare(`SELECT 'email' AS kind, MAX(email) AS key, COUNT(*) AS c FROM reset_requests WHERE created_at > ?
                     GROUP BY email_hash HAVING c >= ? ORDER BY c DESC LIMIT 10`).all(since, th.email),
    ];
    const blockedUsers = db.prepare(`SELECT id, name, email, locked_at, recovery_blocked_until FROM users
      WHERE locked_at IS NOT NULL OR recovery_blocked_until > ? ORDER BY name`).all(now());
    audit(ctx.user.id, 'admin_consultou_recuperacoes', { ...filters, pagina: page }, ctx.ip);
    const notice = {
      invalidado: 'Pedido invalidado.',
      bloqueado: 'Recuperação do usuário bloqueada.',
      desbloqueado: 'Usuário desbloqueado.',
      config: 'Configuração salva.',
    }[ctx.url.searchParams.get('ok')];
    return send(ctx.res, 200, V.admin({
      rows, total, page, totalPages, alerts, filters, csrf: ctx.csrf, user: ctx.user, notice, blockedUsers,
      settings: { ttlMin: Math.round(tokenTtlMs() / 60_000), alertIp: th.ip, alertEmail: th.email },
    }));
  }

  // Item 4: o CSV exporta TODOS os pedidos do filtro, sem limite, em fluxo
  function adminCsv(ctx) {
    if (!requireAdmin(ctx)) return;
    const filters = readFilters(ctx.url.searchParams);
    const { sql, args } = requestQuery(filters);
    // Evita CSV/formula injection ao abrir no Excel
    const cell = (v) => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const iso = (ms) => (ms ? new Date(ms).toISOString() : '');
    const header = ['id', 'email', 'usuario', 'status', 'motivo', 'solicitado_em', 'expira_em', 'ip', 'navegador', 'utilizado_em', 'ip_utilizacao'];
    audit(ctx.user.id, 'admin_exportou_csv', filters, ctx.ip);
    ctx.res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="pedidos-recuperacao.csv"',
    });
    ctx.res.write(`﻿${header.join(',')}\r\n`);
    let buffer = '';
    for (const r of db.prepare(`${sql} ORDER BY created_at DESC, id DESC`).iterate(...args)) {
      buffer += `${[r.id, r.email, r.user_name ?? 'não cadastrado', r.status_atual, r.reason, iso(r.created_at),
        iso(r.expires_at), r.req_ip, r.req_ua, iso(r.used_at), r.used_ip].map(cell).join(',')}\r\n`;
      if (buffer.length > 64_000) {
        ctx.res.write(buffer);
        buffer = '';
      }
    }
    ctx.res.end(buffer);
  }

  function adminInvalidate(ctx, id) {
    if (!requireAdmin(ctx)) return;
    db.prepare(`UPDATE reset_requests SET status = 'invalidado', reason = 'admin'
                WHERE id = ? AND status = 'pendente' AND expires_at > ?`).run(id, now());
    audit(ctx.user.id, 'admin_invalidou_pedido', { request_id: id }, ctx.ip);
    log('admin_invalidou_pedido', { admin_id: ctx.user.id, request_id: id });
    return redirect(ctx.res, '/admin/recuperacoes?ok=invalidado');
  }

  // Baixo: a duração do bloqueio é escolhida pelo admin (1, 6, 24 ou 72 horas)
  function adminBlockUser(ctx, userId) {
    if (!requireAdmin(ctx)) return;
    const hours = Number(ctx.form.get('horas') || 1);
    if (!V.BLOCK_HOURS.includes(hours)) {
      return send(ctx.res, 400, V.error('Valor inválido', 'Duração de bloqueio inválida.', { href: '/admin/recuperacoes', text: 'Voltar' }));
    }
    const t = now();
    tx(db, () => {
      db.prepare("UPDATE users SET recovery_blocked_until = ? WHERE id = ? AND role != 'admin'").run(t + hours * 3_600_000, userId);
      db.prepare(`UPDATE reset_requests SET status = 'invalidado', reason = 'admin'
                  WHERE user_id = ? AND status = 'pendente' AND expires_at > ?`).run(userId, t);
    });
    audit(ctx.user.id, 'admin_bloqueou_recuperacao', { user_id: userId, horas: hours }, ctx.ip);
    return redirect(ctx.res, '/admin/recuperacoes?ok=bloqueado');
  }

  function adminUnblockUser(ctx, userId) {
    if (!requireAdmin(ctx)) return;
    db.prepare('UPDATE users SET locked_at = NULL, recovery_blocked_until = 0 WHERE id = ?').run(userId);
    audit(ctx.user.id, 'admin_desbloqueou_usuario', { user_id: userId }, ctx.ip);
    log('admin_desbloqueou_usuario', { admin_id: ctx.user.id, user_id: userId });
    return redirect(ctx.res, '/admin/recuperacoes?ok=desbloqueado');
  }

  function adminSettings(ctx) {
    if (!requireAdmin(ctx)) return;
    const num = (k) => Number(ctx.form.get(k));
    const ttl = num('ttl_min');
    const alertIp = ctx.form.has('alert_ip_min') ? num('alert_ip_min') : alertThresholds().ip;
    const alertEmail = ctx.form.has('alert_email_min') ? num('alert_email_min') : alertThresholds().email;
    const inRange = (v, a, b) => Number.isInteger(v) && v >= a && v <= b;
    if (!inRange(ttl, 5, 60) || !inRange(alertIp, 2, 1000) || !inRange(alertEmail, 2, 1000)) {
      return send(ctx.res, 400, V.error('Valor inválido',
        'Validade: inteiro entre 5 e 60 minutos. Alertas: inteiro entre 2 e 1000.', { href: '/admin/recuperacoes', text: 'Voltar' }));
    }
    setSetting('token_ttl_min', ttl);
    setSetting('alert_ip_min', alertIp);
    setSetting('alert_email_min', alertEmail);
    audit(ctx.user.id, 'admin_alterou_configuracao', { ttl_min: ttl, alert_ip_min: alertIp, alert_email_min: alertEmail }, ctx.ip);
    return redirect(ctx.res, '/admin/recuperacoes?ok=config');
  }

  // Baixo: tela de auditoria para o administrador
  function adminAudit(ctx) {
    if (!requireAdmin(ctx)) return;
    const actions = db.prepare('SELECT DISTINCT action FROM audit_log ORDER BY action').all().map((r) => r.action);
    const acao = String(ctx.url.searchParams.get('acao') || '');
    const filters = { acao: actions.includes(acao) ? acao : '' };
    const where = filters.acao ? 'WHERE a.action = ?' : '';
    const args = filters.acao ? [filters.acao] : [];
    const total = db.prepare(`SELECT COUNT(*) AS c FROM audit_log a ${where}`).get(...args).c;
    const size = config.adminPageSize;
    const totalPages = Math.max(1, Math.ceil(total / size));
    const page = Math.min(pageParam(ctx.url.searchParams), totalPages);
    const rows = db.prepare(`SELECT a.*, u.email AS actor_email FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id
      ${where} ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?`).all(...args, size, (page - 1) * size);
    return send(ctx.res, 200, V.audit({ rows, total, page, totalPages, actions, filters, user: ctx.user }));
  }

  // Item 2: só com --dev-mailbox, só conexão direta de localhost, nunca via proxy
  function devMailbox(ctx) {
    const remote = normalizeIp(ctx.req.socket.remoteAddress);
    const h = ctx.req.headers;
    const viaProxy = Boolean(h['x-forwarded-for'] || h.forwarded || h['x-real-ip'] || h.via) || trustedProxies.has(remote);
    if (!config.devMailbox || !LOOPBACK.has(remote) || viaProxy) {
      return send(ctx.res, 404, V.error('Não encontrado', 'Página não encontrada.'));
    }
    const rows = db.prepare('SELECT * FROM outbox ORDER BY id DESC LIMIT 50').all();
    return send(ctx.res, 200, V.mailbox(rows, config.baseUrl));
  }

  // ---------- roteador ----------
  async function handle(req, res) {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    const url = new URL(req.url, baseOrigin);

    // TS19: em produção, tudo passa por HTTPS (X-Forwarded-Proto só vale de proxy confiável)
    if (config.forceHttps && requestProto(req) !== 'https') {
      return redirect(res, `https://${new URL(config.baseUrl).host}${url.pathname}${url.search}`, 301);
    }

    const cookies = parseCookies(req.headers.cookie);
    let csrf = cookies.csrf;
    if (!csrf || !TOKEN_PATTERN.test(csrf)) {
      csrf = randomToken();
      addCookie(res, 'csrf', csrf, 12 * 3600);
    }
    const ctx = {
      req, res, url, cookies, csrf, form: null,
      ip: clientIp(req),
      ua: String(req.headers['user-agent'] || '').slice(0, 300),
      user: loadSession(cookies.sid),
    };

    if (req.method === 'POST') {
      // TS18: CSRF (origem + token sincronizado).
      // Com Referrer-Policy: no-referrer o navegador envia "Origin: null" nos POSTs de
      // formulário; nesse caso a proteção fica com o token CSRF + SameSite=Strict.
      const origin = req.headers.origin;
      if (origin && origin !== 'null' && origin !== baseOrigin) {
        req.resume();
        log('csrf_bloqueado', { motivo: 'origin', ip: ctx.ip });
        return send(res, 403, V.error('Requisição recusada', 'Origem da requisição não permitida.'));
      }
      try {
        ctx.form = await readForm(req);
      } catch (err) {
        if (err.status === 413) {
          log('formulario_grande_demais', { ip: ctx.ip, path: url.pathname });
          return send(res, 413, V.tooLarge());
        }
        return send(res, 400, V.error('Requisição inválida', 'Formulário inválido.'));
      }
      if (!cookies.csrf || !safeEqual(ctx.form.get('_csrf') || '', cookies.csrf)) {
        log('csrf_bloqueado', { motivo: 'token', ip: ctx.ip });
        return send(res, 403, V.error('Requisição recusada', 'A sessão do formulário expirou. Recarregue a página e tente de novo.'));
      }
    }

    switch (`${req.method} ${url.pathname}`) {
      case 'GET /': return home(ctx);
      case 'GET /login': return ctx.user ? redirect(res, '/') : send(res, 200, V.login(csrf));
      case 'POST /login': return loginPost(ctx);
      case 'POST /logout': return logout(ctx);
      case 'GET /esqueci-senha': return send(res, 200, V.forgot(csrf));
      case 'POST /esqueci-senha': return forgotPost(ctx);
      case `GET ${RESET_PATH}`: return resetGet(ctx);
      case `POST ${RESET_PATH}`: return resetPost(ctx);
      case 'GET /nao-fui-eu': return notMeGet(ctx);
      case 'POST /nao-fui-eu': return notMePost(ctx);
      case 'GET /admin/recuperacoes': return adminList(ctx);
      case 'GET /admin/recuperacoes.csv': return adminCsv(ctx);
      case 'GET /admin/auditoria': return adminAudit(ctx);
      case 'POST /admin/configuracoes': return adminSettings(ctx);
      case 'GET /dev/caixa-de-email': return devMailbox(ctx);
      default: break;
    }
    if (req.method === 'POST') {
      let m;
      if ((m = url.pathname.match(/^\/admin\/recuperacoes\/(\d+)\/invalidar$/))) return adminInvalidate(ctx, Number(m[1]));
      if ((m = url.pathname.match(/^\/admin\/usuarios\/(\d+)\/bloquear-recuperacao$/))) return adminBlockUser(ctx, Number(m[1]));
      if ((m = url.pathname.match(/^\/admin\/usuarios\/(\d+)\/desbloquear$/))) return adminUnblockUser(ctx, Number(m[1]));
    }
    return send(res, 404, V.error('Não encontrado', 'Página não encontrada.'));
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      log('erro_interno', { erro: err.message });
      if (!res.headersSent) send(res, 500, V.error('Erro interno', 'Ocorreu um erro. Tente novamente.'));
      else res.end();
    });
  });

  return {
    server, db, config, mailer, cleanup,
    listen(port = config.port) {
      return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server.address().port)));
    },
    close() {
      clearInterval(cleanupTimer);
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => {
          db.close();
          resolve();
        });
      });
    },
  };
}
