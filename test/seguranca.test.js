// Plano de testes de segurança (TS01–TS21) do RF Recuperação de Acesso
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { setup, BASE, MIN, PW, NEW_PW, tokenFrom, adminRows } from './helpers.js';

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

test('TS01: token expirado é recusado e aparece como Expirado para o admin', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  env.advance(15 * MIN);
  assert.equal((await env.client().get(`/redefinir-senha?token=${token}`)).status, 410);
  const admin = await env.adminClient();
  assert.equal(adminRows((await admin.get('/admin/recuperacoes')).text)[0].status, 'expirado');
});

test('TS02: reuso do token é recusado', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  assert.equal((await env.resetPassword(env.client(), token)).status, 303);
  assert.equal((await env.resetPassword(env.client(), token, 'Outra#Senha2026')).status, 400);
});

test('TS03: token adulterado (1 caractere, truncado, vazio, gigante) é recusado', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const flipped = token.slice(0, -1) + (token.endsWith('A') ? 'B' : 'A');
  const c = env.client();
  for (const bad of [flipped, token.slice(0, 20), '', 'x'.repeat(5000), sha256(token)]) {
    const r = await c.get(`/redefinir-senha?token=${encodeURIComponent(bad)}`);
    assert.equal(r.status, 400, `token "${bad.slice(0, 15)}…" deveria ser recusado`);
  }
  assert.equal((await c.open(`/redefinir-senha?token=${token}`)).status, 200, 'o token verdadeiro continua válido');
});

test('TS04: força bruta no token é bloqueada por IP', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const c = env.client();
  for (let i = 0; i < 10; i++) {
    const guess = crypto.randomBytes(32).toString('base64url');
    assert.equal((await c.get(`/redefinir-senha?token=${guess}`)).status, 400);
  }
  assert.equal((await c.get(`/redefinir-senha?token=${crypto.randomBytes(32).toString('base64url')}`)).status, 429);
  // após o bloqueio nem o token verdadeiro é testado a partir deste IP
  assert.equal((await env.resetPassword(c, token)).status, 429);
  assert.ok(env.logs.some((l) => l.includes('token_invalido')), 'tentativas ficam registradas no log');
  // a janela passa e o IP volta a funcionar
  env.advance(15 * MIN + 1000);
  assert.equal((await c.get('/redefinir-senha?token=abc')).status, 400);
});

test('TS05: a mensagem e o código HTTP não revelam se o e-mail existe', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  const a = await env.requestReset(c, 'ana@exemplo.test');
  const b = await env.requestReset(c, 'nao-existe@exemplo.test');
  assert.equal(a.status, b.status);
  assert.equal(a.text, b.text);
  // cabeçalhos relevantes iguais (nada de Set-Cookie diferente, etc.)
  for (const h of ['content-type', 'content-length', 'set-cookie', 'location']) assert.deepEqual(a.headers[h], b.headers[h], h);
});

test('TS06: o tempo de resposta não revela se o e-mail existe', async (t) => {
  const env = await setup({ limits: { perEmail: { max: 1000, windowMs: 15 * MIN }, perIp: { max: 1000, windowMs: 60 * MIN } } });
  t.after(env.close);
  const c = env.client();
  const time = async (email) => {
    const start = process.hrtime.bigint();
    await c.post('/esqueci-senha', { email });
    return Number(process.hrtime.bigint() - start) / 1e6;
  };
  for (let i = 0; i < 20; i++) { await time('ana@exemplo.test'); await time(`aquecimento${i}@exemplo.test`); }
  const known = [];
  const unknown = [];
  for (let i = 0; i < 80; i++) {
    known.push(await time('ana@exemplo.test'));
    unknown.push(await time(`desconhecido${i}@exemplo.test`));
  }
  const diff = Math.abs(median(known) - median(unknown));
  t.diagnostic(`mediana cadastrado=${median(known).toFixed(2)}ms, não cadastrado=${median(unknown).toFixed(2)}ms, diferença=${diff.toFixed(2)}ms`);
  assert.ok(diff < 3, `diferença de ${diff.toFixed(2)}ms entre as medianas é alta demais`);
});

test('TS07: limite de solicitações por e-mail (3 em 15 min) e por IP (10 por hora)', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  const responses = [];
  for (let i = 0; i < 5; i++) responses.push(await env.requestReset(c, 'ana@exemplo.test'));
  assert.equal(env.mails('ana@exemplo.test').length, 3, 'só os 3 primeiros enviam e-mail');
  // a resposta continua igual (não vira um oráculo de enumeração)
  assert.ok(responses.every((r) => r.status === 200 && r.text === responses[0].text));
  const blocked = env.app.db.prepare("SELECT COUNT(*) AS c FROM reset_requests WHERE status = 'bloqueado' AND reason = 'limite_email'").get().c;
  assert.equal(blocked, 2);

  // a janela de 15 minutos passa e o usuário consegue pedir de novo
  env.advance(15 * MIN + 1000);
  await env.requestReset(c, 'ana@exemplo.test');
  assert.equal(env.mails('ana@exemplo.test').length, 4);

  // limite por IP: 10 pedidos válidos por hora (já foram 4)
  for (let i = 0; i < 6; i++) assert.equal((await env.requestReset(c, `x${i}@exemplo.test`)).status, 200);
  const over = await env.requestReset(c, 'bruno@exemplo.test');
  assert.equal(over.status, 429);
  assert.equal(env.mails('bruno@exemplo.test').length, 0);
});

test('TS08: Host Header Injection não altera o link enviado', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  await c.get('/esqueci-senha');
  await env.requestReset(c, 'ana@exemplo.test', { headers: { host: 'atacante.example', 'x-forwarded-host': 'atacante.example' } });
  const mail = env.lastMail('ana@exemplo.test');
  assert.ok(mail);
  assert.ok(!mail.body.includes('atacante'), 'o link não pode apontar para o domínio do atacante');
  assert.match(mail.body, new RegExp(`${BASE}/redefinir-senha\\?token=`));
});

test('TS09: a página de redefinição não vaza o token (Referer, cache, terceiros)', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const r = await env.client().open(`/redefinir-senha?token=${token}`);
  assert.equal(r.status, 200);
  assert.equal(r.redirectedFrom.headers.location, '/redefinir-senha', 'o token sai da URL');
  assert.equal(r.redirectedFrom.headers['referrer-policy'], 'no-referrer');
  assert.ok(!r.text.includes(token), 'o token não aparece no HTML');
  assert.equal(r.headers['referrer-policy'], 'no-referrer');
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.match(r.headers['content-security-policy'], /default-src 'none'/);
  assert.match(r.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(r.headers['x-frame-options'], 'DENY');
  assert.ok(!/<script/i.test(r.text), 'sem scripts na página');
  assert.ok(!/(src|href)="https?:\/\//i.test(r.text), 'sem recursos externos');
});

test('TS10: um novo pedido invalida os links anteriores (FA07)', async (t) => {
  const env = await setup();
  t.after(env.close);
  const first = await env.tokenFor('ana@exemplo.test');
  const second = await env.tokenFor('ana@exemplo.test');
  assert.notEqual(first, second);
  assert.equal((await env.client().get(`/redefinir-senha?token=${first}`)).status, 400, 'o link anterior deixa de valer');
  assert.equal((await env.client().open(`/redefinir-senha?token=${second}`)).status, 200, 'só o mais recente funciona');
  const reason = env.app.db.prepare('SELECT status, reason FROM reset_requests ORDER BY id LIMIT 1').get();
  assert.deepEqual({ ...reason }, { status: 'invalidado', reason: 'novo_pedido' });
  assert.equal((await env.resetPassword(env.client(), second)).status, 303);
});

test('TS11: o ID de sessão muda depois da troca (session fixation)', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  await c.login('ana@exemplo.test', PW.ana);
  const before = c.jar.get('sid');
  // o atacante "planta" um sid conhecido: ele também não pode sobreviver
  const token = await env.tokenFor('ana@exemplo.test');
  assert.equal((await env.resetPassword(c, token)).status, 303);
  const after = c.jar.get('sid');
  assert.ok(after && after !== before, 'deveria receber um sid novo');
  const old = await c.get('/', { headers: { cookie: `sid=${before}; csrf=${c.jar.get('csrf')}` } });
  assert.equal(old.status, 303, 'o sid antigo não vale mais');
});

test('TS12: todas as sessões anteriores são encerradas', async (t) => {
  const env = await setup();
  t.after(env.close);
  const devices = [env.client(), env.client(), env.client()];
  for (const d of devices) await d.login('ana@exemplo.test', PW.ana);
  const token = await env.tokenFor('ana@exemplo.test');
  await env.resetPassword(env.client(), token);
  for (const d of devices) assert.equal((await d.get('/')).status, 303);
});

test('TS13: token, senha e sessão ficam guardados só como hash', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const db = env.app.db;
  const req = db.prepare("SELECT token_hash FROM reset_requests WHERE email = 'ana@exemplo.test'").get();
  assert.equal(req.token_hash, sha256(token));
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM reset_requests').all()).includes(token));

  const c = env.client();
  await env.resetPassword(c, token);
  const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(env.ids.ana);
  assert.match(user.password_hash, /^scrypt\$/);
  assert.ok(!user.password_hash.includes(NEW_PW));
  const sid = c.jar.get('sid');
  assert.ok(db.prepare('SELECT 1 FROM sessions WHERE id_hash = ?').get(sha256(sid)));
  assert.ok(!db.prepare('SELECT 1 FROM sessions WHERE id_hash = ?').get(sid));
});

test('TS14: logs e auditoria não contêm token nem senha', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  await env.client().get('/redefinir-senha?token=tokenerrado');
  await env.resetPassword(env.client(), token, 'fraca', 'fraca');
  await env.resetPassword(env.client(), token);
  const admin = await env.adminClient();
  await admin.get('/admin/recuperacoes');

  const audit = JSON.stringify(env.app.db.prepare('SELECT * FROM audit_log').all());
  const everything = env.logs.join('\n') + audit;
  assert.ok(env.logs.length > 0);
  for (const secret of [token, sha256(token), NEW_PW, PW.admin, 'fraca', 'tokenerrado']) {
    assert.ok(!everything.includes(secret), `segredo encontrado nos logs: ${secret.slice(0, 6)}…`);
  }
});

test('TS15: controle de acesso ao painel (página, CSV e ações)', async (t) => {
  const env = await setup();
  t.after(env.close);
  const ana = env.client();
  await ana.login('ana@exemplo.test', PW.ana);
  for (const path of ['/admin/recuperacoes', '/admin/recuperacoes.csv', '/admin/recuperacoes?status=pendente']) {
    assert.equal((await ana.get(path)).status, 403, path);
  }
  // cookie de sessão forjado/aleatório
  const forged = env.client();
  const r = await forged.get('/admin/recuperacoes', { headers: { cookie: `sid=${crypto.randomBytes(32).toString('base64url')}` } });
  assert.equal(r.status, 303);
  // sessão expirada (8h)
  const admin = await env.adminClient();
  env.advance(8 * 60 * MIN + 1000);
  assert.equal((await admin.get('/admin/recuperacoes')).status, 303);
});

test('TS16: IDOR — o token só altera a senha do próprio dono', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const c = env.client();
  // parâmetros extras tentando apontar para o Bruno são ignorados
  const r = await c.post('/redefinir-senha', {
    token, password: NEW_PW, password_confirm: NEW_PW, user_id: String(env.ids.bruno), email: 'bruno@exemplo.test',
  });
  assert.equal(r.status, 303);
  await env.client().login('bruno@exemplo.test', PW.bruno); // senha do Bruno intacta
  await env.client().login('ana@exemplo.test', NEW_PW);

  // usuário comum não consegue invalidar pedido de outro usuário
  const brunoToken = await env.tokenFor('bruno@exemplo.test');
  const reqId = env.app.db.prepare("SELECT id FROM reset_requests WHERE email = 'bruno@exemplo.test'").get().id;
  const ana = env.client();
  await ana.login('ana@exemplo.test', NEW_PW);
  assert.equal((await ana.post(`/admin/recuperacoes/${reqId}/invalidar`)).status, 403);
  assert.equal((await env.client().open(`/redefinir-senha?token=${brunoToken}`)).status, 200);
});

test('TS17: injeção de SQL e XSS são neutralizadas', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  const db = env.app.db;

  // SQL injection no e-mail e no login
  for (const email of ["a'OR'1'='1@x.com", "ana@exemplo.test'--@x.com", 'x@x.com;DROP_TABLE_users'] ) {
    const r = await env.requestReset(c, email);
    assert.ok([200, 400].includes(r.status), `status inesperado ${r.status}`);
  }
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM users').get().c, 3, 'tabela de usuários intacta');
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM outbox').get().c, 0, 'nenhum e-mail enviado');
  assert.equal((await c.post('/login', { email: "' OR 1=1--", password: "' OR '1'='1" })).status, 401);

  // filtro do painel com LIKE malicioso
  const admin = await env.adminClient();
  assert.equal((await admin.get(`/admin/recuperacoes?email=${encodeURIComponent("%' OR 1=1--")}`)).status, 200);

  // XSS armazenado: domínio do e-mail com <script> (o domínio não é mascarado) aparece escapado no painel
  const xss = 'a@"><script>alert(1)</script>.com';
  await env.requestReset(c, xss);
  const page = await admin.get('/admin/recuperacoes');
  assert.ok(!page.text.includes('<script>alert(1)</script>'));
  assert.ok(page.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

  // XSS no User-Agent
  await env.requestReset(c, 'bruno@exemplo.test', { headers: { 'user-agent': '<img src=x onerror=alert(1)>' } });
  assert.ok(!(await admin.get('/admin/recuperacoes')).text.includes('<img src=x'));

  // CSV injection
  await env.requestReset(c, '=HYPERLINK("http://mal")@x.com');
  const csv = await admin.get('/admin/recuperacoes.csv');
  // (e-mail não cadastrado fica mascarado: "=***@x.com", e o "=" inicial é neutralizado)
  assert.ok(csv.text.includes(`"'=***@x.com"`), 'fórmula neutralizada no CSV');
  assert.ok(!/(^|,)"=/m.test(csv.text), 'nenhuma célula começa com =');
});

test('TS18: CSRF — sem token ou de outra origem é recusado; cookies protegidos', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const c = env.client();
  await c.get('/esqueci-senha');

  const noToken = await c.request('POST', '/redefinir-senha', { form: { token, password: NEW_PW, password_confirm: NEW_PW } });
  assert.equal(noToken.status, 403);
  const wrong = await c.request('POST', '/redefinir-senha', {
    form: { _csrf: crypto.randomBytes(32).toString('base64url'), token, password: NEW_PW, password_confirm: NEW_PW },
  });
  assert.equal(wrong.status, 403);
  const crossSite = await c.post('/redefinir-senha', { token, password: NEW_PW, password_confirm: NEW_PW },
    { headers: { origin: 'https://atacante.example' } });
  assert.equal(crossSite.status, 403);
  // "Origin: null" (enviado pelo navegador por causa do no-referrer) sem token CSRF continua recusado
  const nullNoToken = await c.request('POST', '/redefinir-senha', {
    form: { token, password: NEW_PW, password_confirm: NEW_PW }, headers: { origin: 'null' },
  });
  assert.equal(nullNoToken.status, 403);
  // o token não foi consumido pelas tentativas
  assert.equal((await c.open(`/redefinir-senha?token=${token}`)).status, 200);

  // atributos dos cookies
  const r = await env.client().post('/login', { email: 'ana@exemplo.test', password: PW.ana });
  const sidCookie = r.headers['set-cookie'].find((s) => s.startsWith('sid='));
  for (const attr of ['HttpOnly', 'Secure', 'SameSite=Strict']) assert.ok(sidCookie.includes(attr), attr);
});

test('TS19: HTTPS obrigatório quando FORCE_HTTPS está ativo + HSTS', async (t) => {
  const env = await setup({ forceHttps: true, baseUrl: 'https://app.exemplo.test', trustedProxies: ['127.0.0.1'] });
  t.after(env.close);
  const c = env.client();
  const http = await c.get('/redefinir-senha?token=abc');
  assert.equal(http.status, 301);
  assert.equal(http.headers.location, 'https://app.exemplo.test/redefinir-senha?token=abc');
  assert.match(http.headers['strict-transport-security'], /max-age=31536000/);
  const https = await c.get('/login', { headers: { 'x-forwarded-proto': 'https' } });
  assert.equal(https.status, 200);
});

test('TS20: política de senha e senha repetida', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const c = env.client();
  const weak = ['Ab1!', 'semmaiuscula1!', 'SEMMINUSCULA1!', 'SemNumero!!', 'SemEspecial123', 'a'.repeat(200)];
  for (const pw of weak) {
    const r = await env.resetPassword(c, token, pw);
    assert.equal(r.status, 400, `senha fraca aceita: ${pw.slice(0, 20)}`);
  }
  assert.match((await env.resetPassword(c, token, NEW_PW, 'Diferente#2026')).text, /confirmação não confere/);
  assert.match((await env.resetPassword(c, token, PW.ana)).text, /3 últimas senhas/, 'senha atual não pode ser reutilizada');
  // FA04: depois de tantos erros o link continua valendo
  assert.equal((await env.resetPassword(c, token)).status, 303);

  // histórico: depois de 2 trocas, a senha original ainda está entre as 3 últimas
  const t2 = await env.tokenFor('ana@exemplo.test');
  assert.equal((await env.resetPassword(env.client(), t2, 'Segunda#Senha2026')).status, 303);
  const t3 = await env.tokenFor('ana@exemplo.test');
  assert.match((await env.resetPassword(env.client(), t3, PW.ana)).text, /3 últimas senhas/);
});

test('TS21: duas trocas simultâneas com o mesmo token — só uma vence', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const a = env.client();
  const b = env.client();
  await a.get('/esqueci-senha');
  await b.get('/esqueci-senha');
  const [ra, rb] = await Promise.all([
    env.resetPassword(a, token, 'Senha#DaAba1'),
    env.resetPassword(b, token, 'Senha#DaAba2'),
  ]);
  assert.deepEqual([ra.status, rb.status].sort(), [303, 400]);
  const winner = ra.status === 303 ? 'Senha#DaAba1' : 'Senha#DaAba2';
  const loser = ra.status === 303 ? 'Senha#DaAba2' : 'Senha#DaAba1';
  await env.client().login('ana@exemplo.test', winner);
  assert.equal((await env.client().post('/login', { email: 'ana@exemplo.test', password: loser })).status, 401);
  const used = env.app.db.prepare("SELECT COUNT(*) AS c FROM password_history WHERE user_id = ?").get(env.ids.ana).c;
  assert.equal(used, 2, 'só uma senha nova entrou no histórico');
});

test('Extra: caixa de e-mail de desenvolvimento fica desligada em produção', async (t) => {
  const env = await setup({ devMailbox: false });
  t.after(env.close);
  assert.equal((await env.client().get('/dev/caixa-de-email')).status, 404);
});
