// Critérios de aceitação do RF Recuperação de Acesso
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, BASE, MIN, PW, NEW_PW, tokenFrom, adminRows } from './helpers.js';

test('CA1: o link chega por e-mail e deixa de funcionar depois de 15 minutos', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();

  const r = await env.requestReset(c, 'ana@exemplo.test');
  assert.equal(r.status, 200);

  const mail = env.lastMail('ana@exemplo.test');
  assert.ok(mail, 'o e-mail deveria ter sido enviado');
  assert.equal(mail.subject, 'Recuperação de senha');
  assert.match(mail.body, new RegExp(`^${BASE}/redefinir-senha\\?token=[A-Za-z0-9_-]{43}$`, 'm'));
  assert.match(mail.body, /15 minutos/);
  const token = tokenFrom(mail);

  env.advance(15 * MIN - 1000); // 14:59
  assert.equal((await c.open(`/redefinir-senha?token=${token}`)).status, 200, 'ainda deveria valer aos 14min59s');

  env.advance(2000); // 15:01
  const expired = await c.get(`/redefinir-senha?token=${token}`);
  assert.equal(expired.status, 410);
  assert.match(expired.text, /Link expirado/);
  assert.equal((await env.resetPassword(c, token)).status, 410, 'POST com link expirado também é recusado');

  // a senha não mudou
  await env.client().login('ana@exemplo.test', PW.ana);
});

test('CA1: o link vale até o fim do prazo e a troca funciona aos 14 minutos', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  env.advance(14 * MIN);
  assert.equal((await env.resetPassword(env.client(), token)).status, 303);
});

test('CA2: o link funciona uma única vez', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');

  const first = await env.resetPassword(env.client(), token);
  assert.equal(first.status, 303);

  const c2 = env.client();
  const reuseGet = await c2.get(`/redefinir-senha?token=${token}`);
  assert.equal(reuseGet.status, 400);
  assert.match(reuseGet.text, /Link inválido/);
  const reusePost = await env.resetPassword(c2, token, 'Outra#Senha2026');
  assert.equal(reusePost.status, 400);

  // a senha que vale é a da primeira troca
  await env.client().login('ana@exemplo.test', NEW_PW);
  assert.equal((await env.client().post('/login', { email: 'ana@exemplo.test', password: 'Outra#Senha2026' })).status, 401);
});

test('CA3: depois da troca o usuário fica logado sem passar pela tela de login', async (t) => {
  const env = await setup();
  t.after(env.close);
  const token = await env.tokenFor('ana@exemplo.test');
  const c = env.client();

  // fluxo real do navegador: abre o link (token vai para cookie), envia o formulário sem token,
  // com Origin "null" por causa do Referrer-Policy: no-referrer
  const form = await c.open(`/redefinir-senha?token=${token}`);
  assert.equal(form.status, 200);
  const r = await c.post('/redefinir-senha', { password: NEW_PW, password_confirm: NEW_PW },
    { headers: { origin: 'null' } });
  assert.equal(r.status, 303);
  assert.equal(r.headers.location, '/?senha=alterada');
  assert.ok(c.jar.get('sid'), 'deveria receber cookie de sessão');

  const home = await c.get('/?senha=alterada');
  assert.equal(home.status, 200);
  assert.match(home.text, /Olá, Ana Souza/);
  assert.match(home.text, /Senha alterada com sucesso/);

  // senha antiga não funciona mais, a nova sim
  assert.equal((await env.client().post('/login', { email: 'ana@exemplo.test', password: PW.ana })).status, 401);
  await env.client().login('ana@exemplo.test', NEW_PW);

  // e-mail de aviso de alteração
  await new Promise((res) => setTimeout(res, 25));
  assert.equal(env.lastMail('ana@exemplo.test').subject, 'Sua senha foi alterada');
});

test('CA4: as sessões abertas em outros dispositivos são encerradas', async (t) => {
  const env = await setup();
  t.after(env.close);
  const notebook = env.client({ ua: 'notebook' });
  const celular = env.client({ ua: 'celular' });
  await notebook.login('ana@exemplo.test', PW.ana);
  await celular.login('ana@exemplo.test', PW.ana);
  assert.equal((await notebook.get('/')).status, 200);
  assert.equal((await celular.get('/')).status, 200);

  // sessão de OUTRO usuário não pode ser afetada
  const bruno = env.client();
  await bruno.login('bruno@exemplo.test', PW.bruno);

  const token = await env.tokenFor('ana@exemplo.test');
  const tablet = env.client({ ua: 'tablet' });
  assert.equal((await env.resetPassword(tablet, token)).status, 303);

  for (const device of [notebook, celular]) {
    const r = await device.get('/');
    assert.equal(r.status, 303, 'sessão antiga deveria ter sido encerrada');
    assert.equal(r.headers.location, '/login');
  }
  assert.equal((await tablet.get('/')).status, 200, 'o dispositivo que trocou a senha fica logado');
  assert.equal((await bruno.get('/')).status, 200, 'sessões de outros usuários continuam');
  const { c } = env.app.db.prepare('SELECT COUNT(*) AS c FROM sessions WHERE user_id = ? AND revoked = 0').get(env.ids.ana);
  assert.equal(c, 1);
});

test('CA5: a resposta é a mesma para e-mail cadastrado e não cadastrado', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  const cadastrado = await env.requestReset(c, 'ana@exemplo.test');
  const naoCadastrado = await env.requestReset(c, 'ninguem@exemplo.test');

  assert.equal(cadastrado.status, naoCadastrado.status);
  assert.equal(cadastrado.text, naoCadastrado.text, 'o corpo da resposta deve ser idêntico');
  assert.equal(cadastrado.headers['content-length'], naoCadastrado.headers['content-length']);
  assert.match(cadastrado.text, /Se o e-mail estiver cadastrado, você receberá um link/);
  assert.equal(env.mails('ana@exemplo.test').length, 1);
  assert.equal(env.mails('ninguem@exemplo.test').length, 0, 'nenhum e-mail para endereço não cadastrado');
});

test('CA6: o administrador vê todos os pedidos com o status correto', async (t) => {
  const env = await setup();
  t.after(env.close);
  const c = env.client();
  const db = env.app.db;
  const idOf = env.requestIds;

  // expirado
  await env.requestReset(c, 'bruno@exemplo.test');
  env.advance(16 * MIN);
  // utilizado
  const brunoToken = await env.tokenFor('bruno@exemplo.test');
  assert.equal((await env.resetPassword(env.client(), brunoToken)).status, 303);
  // Ana: 1º invalidado (pela troca feita com o 2º), 2º utilizado, 3º pendente, 4º bloqueado (limite de 3 em 15 min)
  await env.requestReset(c, 'ana@exemplo.test');
  const anaToken2 = await env.tokenFor('ana@exemplo.test');
  assert.equal((await env.resetPassword(env.client(), anaToken2)).status, 303);
  await env.requestReset(c, 'ana@exemplo.test');
  await env.requestReset(c, 'ana@exemplo.test');
  // e-mail não cadastrado
  await env.requestReset(c, 'fantasma@exemplo.test');

  const admin = await env.adminClient();
  const page = await admin.get('/admin/recuperacoes');
  assert.equal(page.status, 200);
  const rows = adminRows(page.text);
  const status = Object.fromEntries(rows.map((r) => [r.id, r.status]));

  const [b1, b2] = idOf('bruno@exemplo.test');
  const [a1, a2, a3, a4] = idOf('ana@exemplo.test');
  const [f1] = idOf('fantasma@exemplo.test');
  assert.equal(rows.length, 7, 'todos os pedidos aparecem');
  assert.deepEqual(
    { b1: status[b1], b2: status[b2], a1: status[a1], a2: status[a2], a3: status[a3], a4: status[a4], f1: status[f1] },
    { b1: 'expirado', b2: 'utilizado', a1: 'invalidado', a2: 'utilizado', a3: 'pendente', a4: 'bloqueado', f1: 'sem_cadastro' },
  );
  assert.match(page.text, /não cadastrado/);
  assert.match(page.text, /f\*\*\*@exemplo\.test/, 'e-mail não cadastrado aparece mascarado');
  assert.match(page.text, /limite por e-mail excedido/);
  // o painel nunca mostra o token nem o hash dele
  for (const { token_hash: h } of db.prepare('SELECT token_hash FROM reset_requests WHERE token_hash IS NOT NULL').all()) {
    assert.ok(!page.text.includes(h));
  }
  assert.ok(!page.text.includes(brunoToken));

  // filtro por status
  const onlyBlocked = adminRows((await admin.get('/admin/recuperacoes?status=bloqueado')).text);
  assert.deepEqual(onlyBlocked.map((r) => r.status), ['bloqueado']);

  // consulta do admin fica na auditoria
  const audited = db.prepare("SELECT COUNT(*) AS c FROM audit_log WHERE action = 'admin_consultou_recuperacoes'").get().c;
  assert.ok(audited >= 2);
});

test('CA6: um usuário comum não consegue acessar a tela do administrador', async (t) => {
  const env = await setup();
  t.after(env.close);

  const anon = env.client();
  const r1 = await anon.get('/admin/recuperacoes');
  assert.equal(r1.status, 303);
  assert.equal(r1.headers.location, '/login');

  const ana = env.client();
  await ana.login('ana@exemplo.test', PW.ana);
  assert.equal((await ana.get('/admin/recuperacoes')).status, 403);
  assert.equal((await ana.get('/admin/recuperacoes.csv')).status, 403);
  assert.equal((await ana.post('/admin/configuracoes', { ttl_min: '60' })).status, 403);
  assert.equal((await ana.post('/admin/recuperacoes/1/invalidar')).status, 403);
  assert.ok(!(await ana.get('/')).text.includes('/admin/recuperacoes'), 'o link do painel não aparece para usuário comum');

  const denied = env.app.db.prepare("SELECT COUNT(*) AS c FROM audit_log WHERE action = 'acesso_negado_admin'").get().c;
  assert.equal(denied, 4, 'tentativas negadas ficam registradas');
});

test('Admin: invalidar pedido, bloquear recuperação, mudar validade e exportar CSV', async (t) => {
  const env = await setup();
  t.after(env.close);
  const admin = await env.adminClient();

  // invalidar um pedido pendente
  const token = await env.tokenFor('ana@exemplo.test');
  const id = env.app.db.prepare("SELECT id FROM reset_requests WHERE email = 'ana@exemplo.test'").get().id;
  assert.equal((await admin.post(`/admin/recuperacoes/${id}/invalidar`)).status, 303);
  assert.equal((await env.client().get(`/redefinir-senha?token=${token}`)).status, 400);

  // bloquear a recuperação do Bruno por 1 hora
  await env.requestReset(env.client(), 'bruno@exemplo.test');
  assert.equal((await admin.post(`/admin/usuarios/${env.ids.bruno}/bloquear-recuperacao`)).status, 303);
  const before = env.mails('bruno@exemplo.test').length;
  await env.requestReset(env.client(), 'bruno@exemplo.test');
  assert.equal(env.mails('bruno@exemplo.test').length, before, 'bloqueado: não envia link');

  // mudar a validade do link para 5 minutos (RN01: configurável pelo admin)
  assert.equal((await admin.post('/admin/configuracoes', { ttl_min: '5' })).status, 303);
  assert.equal((await admin.post('/admin/configuracoes', { ttl_min: '999' })).status, 400);
  const t5 = await env.tokenFor('ana@exemplo.test');
  assert.match(env.lastMail('ana@exemplo.test').body, /5 minutos/);
  env.advance(5 * MIN + 1000);
  assert.equal((await env.client().get(`/redefinir-senha?token=${t5}`)).status, 410);

  // CSV
  const csv = await admin.get('/admin/recuperacoes.csv');
  assert.equal(csv.status, 200);
  assert.match(csv.headers['content-type'], /text\/csv/);
  assert.match(csv.text, /"ana@exemplo.test"/);
  assert.ok(!csv.text.includes(t5));
});
