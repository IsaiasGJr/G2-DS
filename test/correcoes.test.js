// Testes das correções da revisão (itens 2 a 11 + baixos)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp, createUser } from '../src/app.js';
import { checkPolicy } from '../src/security.js';
import { setup, Client, BASE, MIN, HOUR, DAY, PW, NEW_PW, sha256, tokenFrom, adminRows } from './helpers.js';

const randomTok = () => crypto.randomBytes(32).toString('base64url');

// ---------------- Item 2 (crítico): caixa de e-mail de desenvolvimento ----------------

test('Item 2: a caixa de e-mail de desenvolvimento vem desligada por padrão', async (t) => {
  const env = await setup();
  t.after(env.close);
  assert.equal(env.app.config.devMailbox, false);
  assert.equal((await env.client().get('/dev/caixa-de-email')).status, 404);
});

test('Item 2: ligada, só responde a acesso direto de localhost, nunca via proxy', async (t) => {
  const env = await setup({ devMailbox: true });
  t.after(env.close);
  const c = env.client();
  assert.equal((await c.get('/dev/caixa-de-email')).status, 200, 'acesso direto de localhost');
  for (const headers of [{ 'x-forwarded-for': '203.0.113.7' }, { forwarded: 'for=203.0.113.7' }, { 'x-real-ip': '203.0.113.7' }, { via: '1.1 nginx' }]) {
    assert.equal((await c.get('/dev/caixa-de-email', { headers })).status, 404, `bloqueado com ${Object.keys(headers)[0]}`);
  }
});

test('Item 2: ligada, mesmo sem cabeçalhos, é recusada se a conexão vem de um proxy confiável', async (t) => {
  const env = await setup({ devMailbox: true, trustedProxies: ['127.0.0.1'] });
  t.after(env.close);
  assert.equal((await env.client().get('/dev/caixa-de-email')).status, 404);
});

test('Item 2: o servidor se recusa a subir com a caixa ligada e NODE_ENV=production', () => {
  const old = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    assert.throws(() => createApp({ dbFile: ':memory:', devMailbox: true, logger: () => {} }), /NODE_ENV=production/);
  } finally {
    process.env.NODE_ENV = old;
  }
});

// ---------------- Item 3: IP real atrás de proxy ----------------

test('Item 3: sem proxy confiável, X-Forwarded-For é ignorado (não dá para forjar IP) e gera aviso', async (t) => {
  const env = await setup();
  t.after(env.close);
  await env.requestReset(env.client(), 'ana@exemplo.test', { headers: { 'x-forwarded-for': '6.6.6.6' } });
  const row = env.app.db.prepare('SELECT req_ip FROM reset_requests').get();
  assert.equal(row.req_ip, '127.0.0.1');
  assert.ok(env.logs.some((l) => l.includes('aviso_proxy_nao_confiavel')));
});

test('Item 3: com proxy confiável, o IP real do cliente é usado e cada cliente tem seu próprio limite', async (t) => {
  const env = await setup({ trustedProxies: ['127.0.0.1'] });
  t.after(env.close);
  const a = env.client({ headers: { 'x-forwarded-for': '198.51.100.1' } });
  const b = env.client({ headers: { 'x-forwarded-for': '198.51.100.2' } });
  // o cliente tenta forjar um IP à esquerda; vale o IP que o proxy viu (mais à direita)
  const spoof = env.client({ headers: { 'x-forwarded-for': '10.9.9.9, 198.51.100.3' } });
  await env.requestReset(spoof, 'z@exemplo.test');
  assert.equal(env.app.db.prepare('SELECT req_ip FROM reset_requests').get().req_ip, '198.51.100.3');

  for (let i = 0; i < 10; i++) assert.equal((await env.requestReset(a, `a${i}@exemplo.test`)).status, 200);
  assert.equal((await env.requestReset(a, 'a99@exemplo.test')).status, 429, 'cliente A estourou o limite');
  assert.equal((await env.requestReset(b, 'b1@exemplo.test')).status, 200, 'cliente B não é afetado');
});

// ---------------- Item 4: paginação ----------------

test('Item 4: o painel pagina e o CSV exporta todos os pedidos (sem o limite de 1000)', async (t) => {
  const env = await setup();
  t.after(env.close);
  const db = env.app.db;
  const ins = db.prepare(`INSERT INTO reset_requests (user_id, email, email_hash, status, reason, created_at, expires_at, req_ip, req_ua)
                          VALUES (?, ?, ?, 'sem_cadastro', 'email_nao_cadastrado', ?, ?, '127.0.0.1', 'x')`);
  const total = 1120;
  db.exec('BEGIN');
  for (let i = 0; i < total; i++) ins.run(null, `u***@exemplo.test`, sha256(`u${i}@exemplo.test`), env.clock.t - i * 1000, env.clock.t);
  db.exec('COMMIT');

  const admin = await env.adminClient();
  const p1 = await admin.get('/admin/recuperacoes');
  assert.match(p1.text, new RegExp(`data-total="${total}"`));
  assert.equal(adminRows(p1.text).length, 50);
  assert.match(p1.text, /Página 1 de 23/);
  const last = await admin.get('/admin/recuperacoes?pagina=23');
  assert.equal(adminRows(last.text).length, total - 22 * 50);
  // o pedido mais antigo (id 1120, criado por último no passado) é acessível
  assert.ok(adminRows(last.text).some((r) => r.id === total));
  // página fora do intervalo cai na última, sem erro
  assert.equal((await admin.get('/admin/recuperacoes?pagina=9999')).status, 200);
  // filtros são mantidos nos links de paginação
  assert.match((await admin.get('/admin/recuperacoes?status=sem_cadastro')).text, /status=sem_cadastro&amp;pagina=2/);

  const csv = await admin.get('/admin/recuperacoes.csv');
  const lines = csv.text.trim().split('\r\n');
  assert.equal(lines.length, total + 1, 'cabeçalho + todos os pedidos');
});

// ---------------- Item 5: token fora da URL ----------------

test('Item 5: o token sai da URL no primeiro acesso e fica num cookie HttpOnly', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const c = env.client();

  const first = await c.get(`/redefinir-senha?token=${token}`);
  assert.equal(first.status, 303);
  assert.equal(first.headers.location, '/redefinir-senha', 'redireciona para a URL sem o token');
  const cookie = first.headers['set-cookie'].find((s) => s.startsWith('rt='));
  for (const attr of ['HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/redefinir-senha']) assert.ok(cookie.includes(attr), attr);
  const maxAge = Number(cookie.match(/Max-Age=(\d+)/)[1]);
  assert.ok(maxAge > 0 && maxAge <= 15 * 60, `o cookie dura no máximo o prazo do link (15 min), veio ${maxAge}s`);

  const form = await c.get('/redefinir-senha');
  assert.equal(form.status, 200);
  assert.ok(!form.text.includes(token), 'o token não aparece no HTML');

  // envio sem token no formulário: o servidor usa o cookie
  const done = await c.post('/redefinir-senha', { password: NEW_PW, password_confirm: NEW_PW });
  assert.equal(done.status, 303);
  assert.ok(!c.jar.has('rt'), 'o cookie do token é apagado depois da troca');

  // sem cookie e sem token: link inválido
  assert.equal((await env.client().get('/redefinir-senha')).status, 400);
});

// ---------------- Item 6: limites persistentes ----------------

test('Item 6: o bloqueio por força bruta sobrevive a um reinício do servidor', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rf-'));
  const dbFile = path.join(dir, 'app.db');
  let app2;
  const clock = { t: Date.parse('2026-12-04T15:00:00Z') };
  const make = () => createApp({ dbFile, baseUrl: BASE, now: () => clock.t, logger: () => {} });

  const app1 = make();
  await createUser(app1.db, { email: 'ana@exemplo.test', name: 'Ana Souza', password: PW.ana }, clock.t);
  const c1 = new Client(await app1.listen(0));
  for (let i = 0; i < 10; i++) await c1.get(`/redefinir-senha?token=${randomTok()}`);
  for (let i = 0; i < 10; i++) await c1.post('/login', { email: 'ana@exemplo.test', password: `errada${i}` });
  await app1.close();

  app2 = make(); // "reinício"
  // fecha o banco ANTES de apagar a pasta (no Windows o arquivo aberto fica travado)
  t.after(async () => {
    await app2.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const c2 = new Client(await app2.listen(0));
  assert.equal((await c2.get(`/redefinir-senha?token=${randomTok()}`)).status, 429, 'token: continua bloqueado');
  assert.equal((await c2.post('/login', { email: 'ana@exemplo.test', password: PW.ana })).status, 429, 'login: continua bloqueado');
  // a chave do limitador (IP/e-mail) não fica em texto puro no banco
  const keys = JSON.stringify(app2.db.prepare('SELECT key_hash FROM rate_events').all());
  assert.ok(!keys.includes('127.0.0.1') && !keys.includes('ana@'));
});

// ---------------- Item 7: abuso de pedidos contra a vítima ----------------
// FA07 foi mantida por decisão do usuário: um pedido novo invalida o anterior.
// A proteção contra quem pede links em nome da vítima é o intervalo mínimo (RN13) + o limite (RN05).

test('Item 7: pedidos repetidos em menos de 1 minuto não derrubam o link da vítima', async (t) => {
  const env = await setup({ limits: { cooldownMs: 60_000 } });
  t.after(env.close);
  const victimToken = await env.tokenFor('ana@exemplo.test');
  const attacker = env.client({ ua: 'atacante' });
  await env.requestReset(attacker, 'ana@exemplo.test');
  await env.requestReset(attacker, 'ana@exemplo.test');
  assert.equal(env.mails('ana@exemplo.test').length, 1, 'nenhum link novo foi gerado');
  assert.equal((await env.client().open(`/redefinir-senha?token=${victimToken}`)).status, 200, 'o link da vítima continua valendo');
  // depois de 1 minuto, um pedido novo invalida o anterior (FA07)
  env.advance(61_000);
  await env.requestReset(attacker, 'ana@exemplo.test');
  assert.equal((await env.client().get(`/redefinir-senha?token=${victimToken}`)).status, 400);
  // e o limite de 3 pedidos em 15 min impede que isso se repita sem parar
  env.advance(61_000);
  await env.requestReset(attacker, 'ana@exemplo.test');
  env.advance(61_000);
  await env.requestReset(attacker, 'ana@exemplo.test');
  assert.equal(env.mails('ana@exemplo.test').length, 3, 'no máximo 3 links em 15 min');
});

test('Item 7: intervalo mínimo de 1 minuto entre e-mails para o mesmo endereço', async (t) => {
  const env = await setup({ limits: { cooldownMs: 60_000 } });
  t.after(env.close);
  const c = env.client();
  const r1 = await env.requestReset(c, 'ana@exemplo.test');
  const r2 = await env.requestReset(c, 'ana@exemplo.test');
  assert.equal(r1.text, r2.text, 'a resposta continua igual');
  assert.equal(env.mails('ana@exemplo.test').length, 1, 'o 2º pedido em menos de 1 min não envia e-mail');
  assert.equal(env.app.db.prepare("SELECT COUNT(*) AS c FROM reset_requests WHERE reason = 'intervalo_minimo'").get().c, 1);
  env.advance(61_000);
  await env.requestReset(c, 'ana@exemplo.test');
  assert.equal(env.mails('ana@exemplo.test').length, 2);
});

// ---------------- Item 8: senhas comuns ----------------

test('Item 8: senhas comuns, sequências e dados pessoais são recusados', async (t) => {
  const user = { name: 'Ana Souza', email: 'anasouza@exemplo.test' };
  const rejected = ['Senha@123', 'P@ssw0rd1', 'Brasil#2026', 'Flamengo@10', 'Qwerty#2026', 'Novasenha#1',
    'Ab#12345678', 'Zzzz#9999x', 'Souza#Forte91', 'Anasouza#77', 'Abcd#Forte91'];
  for (const pw of rejected) assert.ok(checkPolicy(pw, user).length > 0, `deveria recusar ${pw}`);
  for (const pw of [NEW_PW, 'Trem#Laranja58', 'Cafe!Moido2026']) assert.deepEqual(checkPolicy(pw, user), [], `deveria aceitar ${pw}`);

  // e o fluxo usa a checagem
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const r = await env.resetPassword(env.client(), token, 'Senha@123');
  assert.equal(r.status, 400);
  assert.match(r.text, /muito comum/);
});

// ---------------- Item 9: "Não fui eu" ----------------

test('Item 9: o link "Não fui eu" bloqueia a conta, encerra sessões e o admin desbloqueia', async (t) => {
  const env = await setup();
  t.after(env.close);
  const attacker = env.client({ ua: 'atacante' });
  const token = await env.tokenFor('ana@exemplo.test');
  assert.equal((await env.resetPassword(attacker, token)).status, 303);
  assert.equal((await attacker.get('/')).status, 200, 'atacante logado');
  await new Promise((r) => setTimeout(r, 25));

  const mail = env.lastMail('ana@exemplo.test');
  assert.equal(mail.subject, 'Sua senha foi alterada');
  const link = mail.body.match(/\/nao-fui-eu\?token=([A-Za-z0-9_-]+)/);
  assert.ok(link, 'o aviso tem o link "Não fui eu"');

  // abrir o link (GET) só mostra a confirmação: não bloqueia sozinho
  const victim = env.client();
  const confirm = await victim.get(`/nao-fui-eu?token=${link[1]}`);
  assert.equal(confirm.status, 200);
  assert.equal((await attacker.get('/')).status, 200);

  const locked = await victim.post('/nao-fui-eu', { token: link[1] });
  assert.equal(locked.status, 200);
  assert.match(locked.text, /Conta bloqueada/);
  assert.equal((await attacker.get('/')).status, 303, 'sessão do atacante encerrada');
  const login = await env.client().post('/login', { email: 'ana@exemplo.test', password: NEW_PW });
  assert.equal(login.status, 403);
  assert.match(login.text, /bloqueada por segurança/);
  await env.requestReset(env.client(), 'ana@exemplo.test');
  assert.equal(env.mails('ana@exemplo.test').length, 2, 'conta bloqueada não recebe link de recuperação');
  assert.equal((await victim.post('/nao-fui-eu', { token: link[1] })).status, 400, 'o link só funciona uma vez');

  const admin = await env.adminClient();
  const panel = await admin.get('/admin/recuperacoes');
  assert.match(panel.text, new RegExp(`data-user="${env.ids.ana}"`));
  assert.match(panel.text, /Conta bloqueada/);
  assert.equal((await admin.post(`/admin/usuarios/${env.ids.ana}/desbloquear`)).status, 303);
  await env.client().login('ana@exemplo.test', NEW_PW);
  const actions = env.app.db.prepare('SELECT action FROM audit_log').all().map((r) => r.action);
  assert.ok(actions.includes('conta_bloqueada_pelo_usuario') && actions.includes('admin_desbloqueou_usuario'));
});

// ---------------- Item 10: LGPD / retenção ----------------

test('Item 10: e-mail não cadastrado é guardado mascarado e a busca exata ainda funciona', async (t) => {
  const env = await setup();
  t.after(env.close);
  await env.requestReset(env.client(), 'fulano.terceiro@empresa.test');
  const dump = JSON.stringify(env.app.db.prepare('SELECT * FROM reset_requests').all());
  assert.ok(!dump.includes('fulano.terceiro'), 'o e-mail de terceiro não fica em texto puro');
  assert.ok(dump.includes('f***@empresa.test'));
  const admin = await env.adminClient();
  const r = await admin.get('/admin/recuperacoes?email=fulano.terceiro%40empresa.test');
  assert.equal(adminRows(r.text).length, 1, 'o admin acha o pedido digitando o e-mail completo');
});

test('Item 10: a limpeza apaga pedidos, sessões, e-mails e auditoria vencidos', async (t) => {
  const env = await setup();
  t.after(env.close);
  const db = env.app.db;
  const c = env.client();
  await c.login('ana@exemplo.test', PW.ana);
  await env.tokenFor('ana@exemplo.test');
  const admin = await env.adminClient();
  await admin.get('/admin/recuperacoes');
  const count = (table) => db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get().c;
  assert.ok(count('reset_requests') > 0 && count('sessions') > 0 && count('outbox') > 0 && count('audit_log') > 0);

  env.advance(89 * DAY);
  env.app.cleanup();
  assert.equal(count('reset_requests'), 1, 'pedidos com menos de 90 dias ficam');
  assert.equal(count('sessions'), 0, 'sessões expiradas saem');
  assert.equal(count('outbox'), 0, 'e-mails com mais de 7 dias saem');

  env.advance(2 * DAY);
  env.app.cleanup();
  assert.equal(count('reset_requests'), 0, 'pedidos com mais de 90 dias saem (IP e navegador junto)');
  env.advance(365 * DAY);
  env.app.cleanup();
  assert.equal(count('audit_log'), 0);
});

test('Item 10: a migração mascara e-mails não cadastrados gravados pela versão anterior', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rf-'));
  const dbFile = path.join(dir, 'antigo.db');
  // banco no formato antigo: sem email_hash, e-mail de terceiro em texto puro
  const { DatabaseSync } = await import('node:sqlite');
  const old = new DatabaseSync(dbFile);
  old.exec(`CREATE TABLE reset_requests (id INTEGER PRIMARY KEY, user_id INTEGER, email TEXT NOT NULL, token_hash TEXT UNIQUE,
    status TEXT NOT NULL, reason TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER,
    req_ip TEXT, req_ua TEXT, used_ip TEXT);
    INSERT INTO reset_requests (user_id, email, status, created_at, expires_at) VALUES (NULL, 'terceiro@empresa.test', 'sem_cadastro', 1, 2);`);
  old.close();
  const app = createApp({ dbFile, logger: () => {}, now: () => 1000 });
  t.after(async () => {
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const row = app.db.prepare('SELECT email, email_hash FROM reset_requests').get();
  assert.equal(row.email, 't***@empresa.test');
  assert.equal(row.email_hash, sha256('terceiro@empresa.test'));
});

// ---------------- Item 11: password spraying ----------------

test('Item 11: muitas falhas de login do mesmo IP em contas diferentes bloqueiam o IP', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  for (let i = 0; i < 30; i++) assert.equal((await c.post('/login', { email: `conta${i}@exemplo.test`, password: 'Senha@123' })).status, 401);
  assert.equal((await c.post('/login', { email: 'bruno@exemplo.test', password: PW.bruno })).status, 429);
});

test('Item 11: muitas falhas na mesma conta, de IPs diferentes, bloqueiam a conta', async (t) => {
  const env = await setup({ trustedProxies: ['127.0.0.1'] });
  t.after(env.close);
  for (let i = 0; i < 10; i++) {
    const c = env.client({ headers: { 'x-forwarded-for': `203.0.113.${i + 1}` } });
    assert.equal((await c.post('/login', { email: 'ana@exemplo.test', password: `errada${i}` })).status, 401);
  }
  const fresh = env.client({ headers: { 'x-forwarded-for': '203.0.113.200' } });
  assert.equal((await fresh.post('/login', { email: 'ana@exemplo.test', password: PW.ana })).status, 429);
  await fresh.login('bruno@exemplo.test', PW.bruno); // outra conta segue normal
  env.advance(15 * MIN + 1000);
  await env.client({ headers: { 'x-forwarded-for': '203.0.113.201' } }).login('ana@exemplo.test', PW.ana);
});

// ---------------- Baixos ----------------

test('Baixo: o filtro de data usa o fuso configurado', async (t) => {
  // 05/12 01:30 UTC = 04/12 22:30 em São Paulo
  const env = await setup({ clockStart: Date.parse('2026-12-05T01:30:00Z') });
  t.after(env.close);
  await env.requestReset(env.client(), 'ana@exemplo.test');
  const admin = await env.adminClient();
  assert.equal(adminRows((await admin.get('/admin/recuperacoes?de=2026-12-04&ate=2026-12-04')).text).length, 1);
  assert.equal(adminRows((await admin.get('/admin/recuperacoes?de=2026-12-05')).text).length, 0);
});

test('Baixo: o admin escolhe a duração do bloqueio e os limites de alerta', async (t) => {
  const env = await setup();
  t.after(env.close);
  let admin = await env.adminClient();
  assert.equal((await admin.post(`/admin/usuarios/${env.ids.bruno}/bloquear-recuperacao`, { horas: '24' })).status, 303);
  assert.equal((await admin.post(`/admin/usuarios/${env.ids.bruno}/bloquear-recuperacao`, { horas: '5' })).status, 400);
  env.advance(23 * HOUR);
  await env.requestReset(env.client(), 'bruno@exemplo.test');
  assert.equal(env.mails('bruno@exemplo.test').length, 0, 'ainda bloqueado após 23h');
  env.advance(2 * HOUR);
  await env.requestReset(env.client(), 'bruno@exemplo.test');
  assert.equal(env.mails('bruno@exemplo.test').length, 1, 'liberado após 24h');

  // alerta: com o padrão (5 por IP) 2 pedidos não alertam; com limite 2, alertam
  await env.requestReset(env.client(), 'x@exemplo.test');
  admin = await env.adminClient(); // a sessão anterior expirou (8h) com o avanço do relógio
  assert.ok(!(await admin.get('/admin/recuperacoes')).text.includes('Volume anormal'));
  assert.equal((await admin.post('/admin/configuracoes', { ttl_min: '15', alert_ip_min: '2', alert_email_min: '4' })).status, 303);
  assert.ok((await admin.get('/admin/recuperacoes')).text.includes('Volume anormal'));
  assert.equal((await admin.post('/admin/configuracoes', { ttl_min: '15', alert_ip_min: '1', alert_email_min: '4' })).status, 400);
});

test('Baixo: tela de auditoria para o admin, com filtro, e negada a usuário comum', async (t) => {
  const env = await setup();
  t.after(env.close);
  const ana = env.client();
  await ana.login('ana@exemplo.test', PW.ana);
  await ana.get('/admin/recuperacoes'); // gera "acesso_negado_admin"
  assert.equal((await ana.get('/admin/auditoria')).status, 403);
  const admin = await env.adminClient();
  await admin.get('/admin/recuperacoes');
  const page = await admin.get('/admin/auditoria');
  assert.equal(page.status, 200);
  assert.match(page.text, /acesso_negado_admin/);
  assert.match(page.text, /admin_consultou_recuperacoes/);
  const filtered = await admin.get('/admin/auditoria?acao=acesso_negado_admin');
  assert.ok(!filtered.text.includes('<td>admin_consultou_recuperacoes</td>'));
  assert.match(filtered.text, /ana@exemplo\.test/);
});

test('Baixo: formulário maior que 10 KB recebe 413 com mensagem', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  await c.get('/esqueci-senha');
  const r = await c.request('POST', '/esqueci-senha', {
    rawBody: `_csrf=${c.jar.get('csrf')}&email=${'a'.repeat(20_000)}`,
    contentType: 'application/x-www-form-urlencoded',
  });
  assert.equal(r.status, 413);
  assert.match(r.text, /Formulário muito grande/);
});

test('Baixo: logout encerra a sessão', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  await c.login('ana@exemplo.test', PW.ana);
  const sid = c.jar.get('sid');
  const r = await c.post('/logout');
  assert.equal(r.status, 303);
  assert.equal(r.headers.location, '/login');
  assert.equal((await c.get('/', { headers: { cookie: `sid=${sid}` } })).status, 303, 'o sid antigo não vale mais');
});
