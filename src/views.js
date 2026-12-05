// Todo texto vindo do usuário passa por esc() antes de ir para o HTML (TS17 - XSS)
export const esc = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

let timeZone = 'America/Sao_Paulo';
export const setTimeZone = (tz) => { timeZone = tz; };
export const fmt = (ms) => (ms ? new Date(ms).toLocaleString('pt-BR', { timeZone }) : '—');

export const STATUS_LABEL = {
  pendente: 'Pendente',
  utilizado: 'Utilizado',
  expirado: 'Expirado',
  invalidado: 'Invalidado',
  bloqueado: 'Bloqueado',
  sem_cadastro: 'Ignorado',
};

export const REASON_LABEL = {
  novo_pedido: 'substituído por um novo pedido',
  senha_alterada: 'senha já alterada',
  admin: 'invalidado pelo administrador',
  conta_bloqueada: 'conta bloqueada por segurança',
  limite_email: 'limite por e-mail excedido',
  limite_ip: 'limite por IP excedido',
  intervalo_minimo: 'pedido repetido em menos de 1 minuto',
  bloqueio_admin: 'recuperação bloqueada pelo administrador',
  email_nao_cadastrado: 'e-mail não cadastrado',
};

export const BLOCK_HOURS = [1, 6, 24, 72];

const CSS = `
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5d6675;--line:#dde1e7;--brand:#2851c7;--brand-ink:#fff;
--ok-bg:#e6f4ea;--ok:#1e6b34;--err-bg:#fdecec;--err:#a32020;--warn-bg:#fff4d6;--warn:#7a5300}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--ink:#e7eaf0;--muted:#9aa3b2;--line:#323843;
--brand:#7a9bff;--brand-ink:#0d1220;--ok-bg:#183323;--ok:#8ad6a2;--err-bg:#3a1c1c;--err:#ff9e9e;--warn-bg:#3a3018;--warn:#f0cb73}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:440px;margin:48px auto;padding:0 16px}
main.wide{max-width:1200px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:1.45rem;margin:0 0 6px}
h2{font-size:1.1rem;margin:28px 0 10px}
p{margin:0 0 14px}
.muted{color:var(--muted);font-size:.92rem}
label{display:block;font-weight:600;font-size:.92rem;margin:14px 0 6px}
input,select{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);font:inherit}
input:focus,select:focus{outline:2px solid var(--brand);outline-offset:1px}
.btn,button{display:inline-block;border:0;border-radius:8px;padding:10px 16px;background:var(--brand);color:var(--brand-ink);
font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
.btn.secondary,button.secondary{background:transparent;color:var(--ink);border:1px solid var(--line)}
button.danger{background:var(--err);color:var(--card)}
button.small,select.small{padding:4px 8px;font-size:.82rem;width:auto}
.full{width:100%;margin-top:20px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:18px}
.row form{margin:0}
.inline{display:flex;gap:6px;align-items:center;margin:0}
a{color:var(--brand)}
.alert{border-radius:8px;padding:10px 14px;margin:0 0 16px;font-size:.94rem}
.alert.ok{background:var(--ok-bg);color:var(--ok)}
.alert.err{background:var(--err-bg);color:var(--err)}
.alert.warn{background:var(--warn-bg);color:var(--warn)}
.alert ul{margin:4px 0 0;padding-left:20px}
ul.rules{font-size:.88rem;color:var(--muted);padding-left:20px;margin:10px 0 0}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;align-items:end}
.filters label{margin:0 0 4px}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:.88rem}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.78rem;text-transform:uppercase;letter-spacing:.03em;color:var(--muted);white-space:nowrap}
tr:last-child td{border-bottom:0}
td.ua{max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted)}
td.details{max-width:360px;word-break:break-all;color:var(--muted);font-family:ui-monospace,Consolas,monospace;font-size:.8rem}
.badge{display:inline-block;border-radius:999px;padding:2px 9px;font-size:.78rem;font-weight:600;white-space:nowrap}
.s-pendente{background:#e3ebff;color:#2346a8}.s-utilizado{background:var(--ok-bg);color:var(--ok)}
.s-expirado{background:#eceef2;color:#4b5363}.s-invalidado{background:var(--warn-bg);color:var(--warn)}
.s-bloqueado{background:var(--err-bg);color:var(--err)}.s-sem_cadastro{background:#eceef2;color:#4b5363}
@media (prefers-color-scheme:dark){.s-pendente{background:#1f2c52;color:#a9bfff}.s-expirado,.s-sem_cadastro{background:#2a2f38;color:#b6bdc9}}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.pager{display:flex;gap:12px;align-items:center;justify-content:flex-end;margin-top:12px;font-size:.9rem}
pre{white-space:pre-wrap;word-break:break-all;background:var(--bg);padding:12px;border-radius:8px;font-size:.86rem}
`;

const csrfField = (csrf) => `<input type="hidden" name="_csrf" value="${esc(csrf)}">`;

export function page(title, body, { wide = false } = {}) {
  return `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${esc(title)}</title><style>${CSS}</style></head>
<body><main${wide ? ' class="wide"' : ''}>${body}</main></body></html>`;
}

const alertBox = (kind, content) => (content ? `<div class="alert ${kind}" role="${kind === 'err' ? 'alert' : 'status'}">${content}</div>` : '');

export function error(title, message, link = { href: '/login', text: 'Voltar ao login' }) {
  return page(title, `<div class="card"><h1>${esc(title)}</h1><p>${esc(message)}</p>
  <a href="${esc(link.href)}">${esc(link.text)}</a></div>`);
}

export function login(csrf, { error: err, notice } = {}) {
  return page('Entrar', `<div class="card">
  <h1>Entrar</h1><p class="muted">Acesse sua conta.</p>
  ${alertBox('err', err && esc(err))}${alertBox('ok', notice && esc(notice))}
  <form method="post" action="/login">${csrfField(csrf)}
    <label for="email">E-mail</label>
    <input id="email" name="email" type="email" autocomplete="username" required>
    <label for="password">Senha</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button class="full" type="submit">Entrar</button>
  </form>
  <p class="muted" style="margin-top:16px"><a href="/esqueci-senha">Esqueci minha senha</a></p></div>`);
}

export function forgot(csrf, err) {
  return page('Recuperar acesso', `<div class="card">
  <h1>Recuperar acesso</h1>
  <p class="muted">Informe o e-mail da sua conta. Enviaremos um link para criar uma nova senha.</p>
  ${alertBox('err', err && esc(err))}
  <form method="post" action="/esqueci-senha">${csrfField(csrf)}
    <label for="email">E-mail</label>
    <input id="email" name="email" type="email" autocomplete="email" required maxlength="254">
    <button class="full" type="submit">Enviar link</button>
  </form>
  <p class="muted" style="margin-top:16px"><a href="/login">Voltar ao login</a></p></div>`);
}

// CA5: esta página é IDÊNTICA para e-mail cadastrado e não cadastrado
export function forgotDone(ttlMin) {
  return page('Verifique seu e-mail', `<div class="card">
  <h1>Verifique seu e-mail</h1>
  <p>Se o e-mail estiver cadastrado, você receberá um link de recuperação.</p>
  <p class="muted">O link vale por ${ttlMin} minutos e só pode ser usado uma vez. Confira também a caixa de spam.</p>
  <a href="/login">Voltar ao login</a></div>`);
}

// O token NÃO vai no HTML nem na URL: fica num cookie HttpOnly (item 5)
export function resetForm(csrf, errors = []) {
  const errList = errors.length ? `Não foi possível alterar a senha:<ul>${errors.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : '';
  return page('Criar nova senha', `<div class="card">
  <h1>Criar nova senha</h1>
  ${alertBox('err', errList)}
  <form method="post" action="/redefinir-senha">${csrfField(csrf)}
    <label for="password">Nova senha</label>
    <input id="password" name="password" type="password" autocomplete="new-password" required minlength="8" maxlength="128">
    <label for="password_confirm">Confirmar nova senha</label>
    <input id="password_confirm" name="password_confirm" type="password" autocomplete="new-password" required minlength="8" maxlength="128">
    <ul class="rules"><li>Mínimo de 8 caracteres</li><li>Letra maiúscula, letra minúscula, número e caractere especial</li>
    <li>Não pode ser uma senha comum nem conter seu nome ou e-mail</li><li>Diferente das 3 últimas senhas</li></ul>
    <button class="full" type="submit">Salvar e entrar</button>
  </form></div>`);
}

export function resetError(kind) {
  const map = {
    expirado: ['Link expirado', 'Este link de recuperação expirou. Peça um novo link.'],
    invalido: ['Link inválido', 'Este link de recuperação é inválido ou já foi usado. Peça um novo link.'],
    limite: ['Muitas tentativas', 'Muitas tentativas com links inválidos a partir da sua rede. Aguarde alguns minutos.'],
  };
  const [title, msg] = map[kind];
  return error(title, msg, { href: '/esqueci-senha', text: 'Pedir novo link' });
}

export function notMeConfirm(csrf, token) {
  return page('Não fui eu', `<div class="card">
  <h1>Não foi você que trocou a senha?</h1>
  <p>Ao confirmar, sua conta será <strong>bloqueada</strong> na hora: todas as sessões são encerradas e ninguém
  consegue entrar nem pedir nova senha até o suporte liberar o acesso.</p>
  <form method="post" action="/nao-fui-eu">${csrfField(csrf)}
    <input type="hidden" name="token" value="${esc(token)}">
    <button class="full danger" type="submit">Bloquear minha conta</button>
  </form>
  <p class="muted" style="margin-top:16px"><a href="/login">Fui eu, voltar</a></p></div>`);
}

export function notMeDone() {
  return error('Conta bloqueada', 'Sua conta foi bloqueada e todas as sessões foram encerradas. Entre em contato com o suporte para recuperar o acesso.');
}

export function tooLarge() {
  return error('Formulário muito grande', 'Os dados enviados passam do tamanho permitido. Revise o formulário e tente de novo.');
}

export function home(user, changed, csrf) {
  return page('Início', `<div class="card">
  ${alertBox('ok', changed && 'Senha alterada com sucesso. Você já está conectado.')}
  <h1>Olá, ${esc(user.name)}</h1>
  <p class="muted">Conectado como ${esc(user.email)}</p>
  <div class="row">
    ${user.role === 'admin' ? '<a class="btn" href="/admin/recuperacoes">Pedidos de recuperação</a>' : ''}
    <form method="post" action="/logout">${csrfField(csrf)}<button class="secondary" type="submit">Sair</button></form>
  </div></div>`);
}

function pager(page, totalPages, baseQs, path) {
  if (totalPages <= 1) return '';
  const link = (p, label) => {
    const qs = new URLSearchParams(baseQs);
    qs.set('pagina', String(p));
    return `<a href="${path}?${esc(qs.toString())}">${label}</a>`;
  };
  return `<nav class="pager" aria-label="Paginação">
    ${page > 1 ? link(page - 1, '← Anterior') : ''}
    <span>Página ${page} de ${totalPages}</span>
    ${page < totalPages ? link(page + 1, 'Próxima →') : ''}</nav>`;
}

function adminNav(active) {
  const item = (href, label, key) =>
    `<a class="btn${active === key ? '' : ' secondary'}" href="${href}">${label}</a>`;
  return `<div class="row" style="margin:0">${item('/', 'Início', 'inicio')}
    ${item('/admin/recuperacoes', 'Pedidos', 'pedidos')}${item('/admin/auditoria', 'Auditoria', 'auditoria')}</div>`;
}

export function admin({ rows, total, page: pg, totalPages, alerts, filters, csrf, settings, user, notice, blockedUsers }) {
  const opt = (value, label) =>
    `<option value="${value}"${filters.status === value ? ' selected' : ''}>${label}</option>`;
  const qs = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();

  const alertHtml = alerts.length
    ? alertBox('warn', `<strong>Volume anormal na última hora:</strong><ul>${alerts
        .map((a) => `<li>${a.kind === 'ip' ? 'IP' : 'E-mail'} <strong>${esc(a.key)}</strong>: ${a.c} pedidos</li>`)
        .join('')}</ul>`)
    : '';

  const blockedHtml = blockedUsers.length
    ? `<h2>Contas e recuperações bloqueadas</h2><div class="table-wrap"><table>
      <thead><tr><th>Usuário</th><th>Situação</th><th>Ação</th></tr></thead><tbody>
      ${blockedUsers.map((u) => `<tr data-user="${u.id}"><td>${esc(u.name)}<br><span class="muted">${esc(u.email)}</span></td>
        <td>${u.locked_at ? `<span class="badge s-bloqueado">Conta bloqueada</span> <span class="muted">desde ${fmt(u.locked_at)} (“não fui eu”)</span>`
          : `<span class="badge s-invalidado">Recuperação bloqueada</span> <span class="muted">até ${fmt(u.recovery_blocked_until)}</span>`}</td>
        <td><form method="post" action="/admin/usuarios/${u.id}/desbloquear">${csrfField(csrf)}
          <button class="small" type="submit">Desbloquear</button></form></td></tr>`).join('')}
      </tbody></table></div>`
    : '';

  const body = rows.length
    ? rows
        .map((r) => {
          const who = r.user_id
            ? `${esc(r.user_name)}<br><span class="muted">${esc(r.email)}</span>`
            : `<span class="muted">${esc(r.email)}</span><br><em>não cadastrado</em>`;
          const actions = [];
          if (r.status_atual === 'pendente') {
            actions.push(`<form method="post" action="/admin/recuperacoes/${r.id}/invalidar">${csrfField(csrf)}
              <button class="small secondary" type="submit">Invalidar</button></form>`);
          }
          if (r.user_id && r.user_role !== 'admin') {
            actions.push(`<form method="post" action="/admin/usuarios/${r.user_id}/bloquear-recuperacao" class="inline">${csrfField(csrf)}
              <select name="horas" class="small" aria-label="Duração do bloqueio">${BLOCK_HOURS.map((h) => `<option value="${h}">${h}h</option>`).join('')}</select>
              <button class="small secondary" type="submit">Bloquear</button></form>`);
          }
          return `<tr data-id="${r.id}" data-status="${esc(r.status_atual)}">
          <td>${r.id}</td><td>${who}</td><td>${fmt(r.created_at)}</td><td>${fmt(r.expires_at)}</td>
          <td>${esc(r.req_ip)}</td><td class="ua" title="${esc(r.req_ua)}">${esc(r.req_ua)}</td>
          <td><span class="badge s-${esc(r.status_atual)}">${esc(STATUS_LABEL[r.status_atual] || r.status_atual)}</span>
            ${r.reason ? `<br><span class="muted">${esc(REASON_LABEL[r.reason] || r.reason)}</span>` : ''}</td>
          <td>${fmt(r.used_at)}</td><td>${esc(r.used_ip || '—')}</td>
          <td><div class="row" style="margin:0;gap:6px">${actions.join('')}</div></td></tr>`;
        })
        .join('')
    : '<tr><td colspan="10" class="muted">Nenhum pedido encontrado.</td></tr>';

  return page('Pedidos de recuperação', `
  <div class="topbar"><div><h1>Pedidos de recuperação de senha</h1>
  <span class="muted">Administrador: ${esc(user.name)}</span></div>${adminNav('pedidos')}</div>
  ${alertBox('ok', notice && esc(notice))}
  ${alertHtml}
  <form method="get" action="/admin/recuperacoes" class="filters">
    <div><label for="f-email">E-mail</label><input id="f-email" name="email" value="${esc(filters.email)}"></div>
    <div><label for="f-ip">IP</label><input id="f-ip" name="ip" value="${esc(filters.ip)}"></div>
    <div><label for="f-status">Status</label><select id="f-status" name="status">
      ${opt('', 'Todos')}${Object.entries(STATUS_LABEL).map(([k, v]) => opt(k, v)).join('')}</select></div>
    <div><label for="f-de">De</label><input id="f-de" type="date" name="de" value="${esc(filters.de)}"></div>
    <div><label for="f-ate">Até</label><input id="f-ate" type="date" name="ate" value="${esc(filters.ate)}"></div>
    <div><button type="submit">Filtrar</button> <a href="/admin/recuperacoes">Limpar</a></div>
  </form>
  <div class="topbar" style="margin:22px 0 10px"><h2 style="margin:0" data-total="${total}">${total} pedido(s)</h2>
  <a class="btn secondary" href="/admin/recuperacoes.csv${qs ? `?${esc(qs)}` : ''}">Exportar CSV (todos os ${total})</a></div>
  <div class="table-wrap"><table>
    <thead><tr><th>#</th><th>Usuário</th><th>Solicitado em</th><th>Expira em</th><th>IP</th><th>Navegador</th>
    <th>Status</th><th>Utilizado em</th><th>IP da utilização</th><th>Ações</th></tr></thead>
    <tbody>${body}</tbody></table></div>
  ${pager(pg, totalPages, qs, '/admin/recuperacoes')}
  ${blockedHtml}
  <h2>Configuração</h2>
  <form method="post" action="/admin/configuracoes" class="filters" style="max-width:720px">${csrfField(csrf)}
    <div><label for="ttl">Validade do link (min, 5–60)</label>
    <input id="ttl" name="ttl_min" type="number" min="5" max="60" value="${settings.ttlMin}" required></div>
    <div><label for="aip">Alerta: pedidos por IP/hora</label>
    <input id="aip" name="alert_ip_min" type="number" min="2" max="1000" value="${settings.alertIp}" required></div>
    <div><label for="aem">Alerta: pedidos por e-mail/hora</label>
    <input id="aem" name="alert_email_min" type="number" min="2" max="1000" value="${settings.alertEmail}" required></div>
    <div><button type="submit">Salvar</button></div>
  </form>`, { wide: true });
}

export function audit({ rows, total, page: pg, totalPages, actions, filters, user }) {
  const qs = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();
  const body = rows.length
    ? rows.map((r) => `<tr data-audit="${r.id}"><td>${fmt(r.created_at)}</td>
        <td>${r.actor_email ? esc(r.actor_email) : '<span class="muted">—</span>'}</td>
        <td>${esc(r.action)}</td><td>${esc(r.ip || '—')}</td><td class="details">${esc(r.details || '')}</td></tr>`).join('')
    : '<tr><td colspan="5" class="muted">Nenhum registro.</td></tr>';
  return page('Auditoria', `
  <div class="topbar"><div><h1>Auditoria</h1><span class="muted">Administrador: ${esc(user.name)}</span></div>${adminNav('auditoria')}</div>
  <form method="get" action="/admin/auditoria" class="filters" style="max-width:520px">
    <div><label for="f-acao">Ação</label><select id="f-acao" name="acao"><option value="">Todas</option>
    ${actions.map((a) => `<option value="${esc(a)}"${filters.acao === a ? ' selected' : ''}>${esc(a)}</option>`).join('')}</select></div>
    <div><button type="submit">Filtrar</button></div>
  </form>
  <h2>${total} registro(s)</h2>
  <div class="table-wrap"><table><thead><tr><th>Quando</th><th>Quem</th><th>Ação</th><th>IP</th><th>Detalhes</th></tr></thead>
  <tbody>${body}</tbody></table></div>
  ${pager(pg, totalPages, qs, '/admin/auditoria')}`, { wide: true });
}

export function mailbox(rows, baseUrl) {
  const linkify = (text) =>
    esc(text).replace(/(https?:\/\/[^\s<]+)/g, (url) => (url.startsWith(esc(baseUrl)) ? `<a href="${url}">${url}</a>` : url));
  return page('Caixa de e-mail (dev)', `
  <div class="topbar"><div><h1>Caixa de e-mail de desenvolvimento</h1>
  <span class="muted">Ligada com --dev-mailbox. Só responde a acessos diretos de localhost, nunca via proxy.</span></div></div>
  ${rows.length ? rows.map((m) => `<div class="card" style="margin-bottom:12px" data-mail-id="${m.id}">
    <p><strong>Para:</strong> ${esc(m.to_addr)} · <span class="muted">${fmt(m.created_at)}</span><br>
    <strong>Assunto:</strong> ${esc(m.subject)}</p><pre>${linkify(m.body)}</pre></div>`).join('')
    : '<p class="muted">Nenhum e-mail enviado ainda.</p>'}`, { wide: true });
}
