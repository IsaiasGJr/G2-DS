# RF-27 — Recuperação de Acesso

Implementação em Node.js (≥ 22.13), **sem dependências externas** (`node:http`, `node:sqlite`, `node:crypto`, `node:test`).
Todo o trabalho foi feito em **2026-12-04** com o modelo **Claude Opus 5.5** (`claude-opus-5-5`), no **Claude Code** (app desktop, aba Code).

| Entrega | Seção |
|---|---|
| E1. Prompts usados para detalhar o requisito | [E1](#e1-prompts-usados-para-detalhar-o-requisito) |
| E2. Especificação final (critérios de aceite, regras, decisões) | [E2](#e2-especificação-final) |
| E3. Prompts usados na implementação (inclusive os que falharam) | [E3](#e3-prompts-usados-na-implementação) |
| E4. Skills, subagentes e MCPs utilizados | [E4](#e4-skills-subagentes-e-mcps-utilizados) |
| E5. AGENTS.md / CLAUDE.md antes e depois do RF-27 | [E5](#e5-agentsmd--claudemd-antes-e-depois-do-rf-27) |
| Questões 1 a 4 | [Questões](#questões) |

---

## Como rodar

```powershell
npm run dev    # http://localhost:3000 + caixa de e-mail de desenvolvimento em /dev/caixa-de-email
npm start      # sem a caixa de e-mail de desenvolvimento
npm test       # 54 testes: 9 de aceitação, 22 de segurança, 23 das correções
```

Usuários de teste: `src/seed.js`.

| Variável | Para que serve |
|---|---|
| `BASE_URL` | URL pública usada nos links dos e-mails (nunca o cabeçalho `Host`) |
| `TRUSTED_PROXIES` | IPs dos proxies reversos, separados por vírgula. **Obrigatório atrás de Nginx/balanceador** |
| `FORCE_HTTPS=1` | Redireciona HTTP → HTTPS (`X-Forwarded-Proto` só vale vindo de proxy confiável) |
| `NODE_ENV=production` | Impede subir com a caixa de e-mail de desenvolvimento |
| `DEV_MAILBOX=1` | Liga a caixa de e-mail de desenvolvimento (o mesmo que `--dev-mailbox`) |
| `TZ_APP` | Fuso dos filtros e datas do painel (padrão `America/Sao_Paulo`) |
| `DB_FILE`, `PORT` | Arquivo do banco e porta |

| Arquivo | Conteúdo |
|---|---|
| `src/app.js` | Rotas e regras do RF (pedido, link, troca, login automático, "Não fui eu", painel, auditoria, limpeza) |
| `src/security.js` | Hash de senha (scrypt), tokens, política de senha, limitador persistente |
| `src/senhas-comuns.js` | Lista de senhas comuns/vazadas recusadas |
| `src/util.js` | E-mail, máscara LGPD, fuso horário |
| `src/db.js` | Esquema SQLite e migração da versão anterior |
| `src/views.js` | Telas (HTML com escape de tudo que vem do usuário) |
| `src/config.js` | Prazos, limites e retenção |
| `test/aceitacao.test.js` · `test/seguranca.test.js` · `test/correcoes.test.js` | CA1–CA6 · TS01–TS21 · uma prova por correção |
| `AGENTS.md` · `CLAUDE.md` | Instruções da equipe para agentes de IA (ver E5) |
| `.gitignore` | Deixa fora do Git o banco local (`data/`, que tem links de recuperação), `.env`, logs e arquivos de sistema |
| `.claude/launch.json` | Servidor que o navegador embutido do Claude abre (`npm run dev`), citado no E4 |

---

## E1. Prompts usados para detalhar o requisito

Modelo: **Claude Opus 5.5** (`claude-opus-5-5`) no Claude Code. Data: **2026-12-04** (o horário exato de cada prompt não foi registrado; a ordem é cronológica). Os prompts estão transcritos exatamente como foram digitados.

### P1 — Pedido do requisito · ✅ usado (versão inicial)

```text
faça um requisito funcional Recuperação de acesso Tem que enviar um link para a recuperação de senha com o tempo limite para fazer a alteração , depois da alteração da senha o usuário deve entrar diretamente no sistema , o administrador deve ter acesso às informações de pedidos de recuperação de senha, deve pensar em formas de testar a segurança desse RF
```

**Resultado:** RF com descrição, atores, fluxo principal, fluxos alternativos FA01–FA07, regras RN01–RN11, painel do administrador, 6 critérios de aceite e plano de testes de segurança TS01–TS21. A RN01 saiu com **30 minutos** de validade.

### P2 — Ajuste do prazo do link · ✅ usado (substituiu a RN01 do P1)

```text
RN01: O link vale por 15 minutos a partir da geração. Esse prazo pode ser configurado pelo administrador.
```

**Resultado:** RN01, critério de aceite 1 e teste TS01 atualizados para 15 minutos.

### Descartado

| O que | Por que foi descartado |
|---|---|
| RN01 com 30 minutos (gerada no P1) | Substituída pelo P2 (15 minutos). |
| Critério de aceite "deixa de funcionar depois de **30 minutos**" (enviado no P3, ver E3) | Contradizia a RN01 do P2; o prompt foi interrompido e reenviado com 15 minutos (P4). |
| Mudança da FA07 feita pela IA no P6 ("um pedido novo **não** invalida os links anteriores") | O usuário rejeitou no P8: a regra original vale, e um pedido novo **invalida** os links anteriores. Ver decisão D05. |



---

## E2. Especificação final

### RF-27 — Recuperação de Acesso

**Descrição:** o usuário que esqueceu a senha recebe por e-mail um link de uso único, com prazo de validade, para criar uma nova senha. Depois da troca, entra no sistema direto, sem fazer login. O administrador consulta e gerencia os pedidos de recuperação.

**Atores:** Usuário, Administrador, Sistema de e-mail. **Prioridade:** Alta. **Categoria:** Segurança / Autenticação.

**Pré-condições:** usuário com e-mail cadastrado; serviço de e-mail configurado; acesso só por HTTPS em produção.

### Fluxo principal
1. Na tela de login, o usuário clica em **"Esqueci minha senha"** e informa o e-mail.
2. O sistema mostra *"Se o e-mail estiver cadastrado, você receberá um link de recuperação"*, **igual** para qualquer e-mail.
3. O sistema gera um token aleatório, guarda **só o hash** e envia o link por e-mail.
4. O usuário abre o link. O sistema valida o token, guarda-o num cookie HttpOnly e redireciona para `/redefinir-senha` **sem o token na URL**.
5. O usuário digita e confirma a nova senha.
6. O sistema valida a política de senha, salva o hash e marca o token como **utilizado**.
7. O sistema encerra **todas** as sessões do usuário, invalida os outros links ainda válidos, cria uma **sessão nova** e leva o usuário para a página inicial com "Senha alterada com sucesso. Você já está conectado."
8. O sistema envia o e-mail "Sua senha foi alterada" com data, IP e o link **"Não fui eu"**.

### Fluxos alternativos
| Código | Situação | Comportamento |
|---|---|---|
| FA01 | E-mail não cadastrado | Mesma mensagem do passo 2; nada é enviado; o pedido fica registrado com o e-mail mascarado |
| FA02 | Link expirado | "Link expirado" (HTTP 410) e opção de pedir outro |
| FA03 | Link já usado ou inválido | "Link inválido" (HTTP 400) e opção de pedir outro |
| FA04 | Senha fora da política | Mostra as regras não atendidas; o link continua válido |
| FA05 | Confirmação diferente | Erro; nada é alterado |
| FA06 | Limite de pedidos excedido | Por e-mail: mesma mensagem genérica, sem envio. Por IP: HTTP 429 |
| FA07 | Usuário pede um novo link | Os links anteriores ainda válidos são **invalidados**; só o mais recente funciona *(mantida, ver D05)* |
| FA08 | Novo pedido em menos de 1 minuto | Mesma mensagem genérica, sem novo e-mail e **sem invalidar** o link anterior *(nova)* |
| FA09 | Conta bloqueada ("Não fui eu") | Login e recuperação recusados até o administrador desbloquear *(nova)* |
| FA10 | Usuário clica em "Não fui eu" | Tela de confirmação; ao confirmar, a conta é bloqueada e todas as sessões são encerradas *(nova)* |

### Regras de negócio
| Código | Regra |
|---|---|
| RN01 | O link vale **15 minutos** a partir da geração; o administrador pode mudar (5 a 60 min) |
| RN02 | O link funciona **uma única vez** |
| RN03 | Token de 256 bits de gerador criptograficamente seguro |
| RN04 | No banco só o **hash** do token (SHA-256) |
| RN05 | Até **3 pedidos por e-mail a cada 15 min** e **10 por IP por hora** |
| RN06 | Senha: mínimo 8 caracteres, maiúscula, minúscula, número e especial; diferente das 3 últimas; **não pode ser senha comum** (inclusive com @→a, 0→o…), **sequência óbvia** (1234, abcd, qwer, aaaa) nem **conter nome ou e-mail** do usuário |
| RN07 | Senha guardada com hash forte (scrypt + salt) |
| RN08 | Depois da troca, todas as sessões são encerradas |
| RN09 | O login automático gera um **ID de sessão novo** |
| RN10 | O link usa a URL base configurada, **nunca** o cabeçalho `Host` |
| RN11 | Páginas com `Referrer-Policy: no-referrer`, CSP sem scripts e sem recursos de terceiros |
| RN12 | O token sai da URL no primeiro acesso e passa a um cookie HttpOnly, `SameSite=Lax`, com prazo igual ao do link *(nova)* |
| RN13 | Intervalo mínimo de **1 minuto** entre e-mails de recuperação para o mesmo endereço *(nova)* |
| RN14 | O link "Não fui eu" vale **7 dias**, uma vez; o GET só mostra a confirmação *(nova)* |
| RN15 | Login: até **30 falhas por IP** (qualquer conta) e **10 falhas por conta** (qualquer IP) a cada 15 min *(nova)* |
| RN16 | Limites de tentativas guardados **no banco**, com a chave em hash *(nova)* |
| RN17 | E-mail de quem não tem cadastro guardado só **mascarado** (`f***@dominio`) *(nova, LGPD)* |
| RN18 | Retenção: pedidos 90 dias, sessões encerradas 30 dias, e-mails de desenvolvimento 7 dias, auditoria 1 ano; histórico só das 3 últimas senhas *(nova, LGPD)* |
| RN19 | O IP do cliente só vem de `X-Forwarded-For` quando a conexão é de um proxy listado em `TRUSTED_PROXIES` *(nova)* |

### Painel do administrador
- **Pedidos de recuperação** (`/admin/recuperacoes`): usuário/e-mail, data do pedido, expiração, IP, navegador, status (Pendente, Utilizado, Expirado, Invalidado, Bloqueado, Ignorado), motivo, data e IP da utilização. **Nunca** mostra token nem hash.
- Filtros por e-mail (parcial, ou exato para e-mails mascarados), IP, status e período (no fuso configurado). Paginação de 50 em 50.
- Ações: invalidar pedido pendente; bloquear a recuperação de um usuário por 1, 6, 24 ou 72 h; desbloquear conta; exportar **todos** os pedidos do filtro em CSV (com neutralização de fórmulas).
- Alertas de volume anormal por IP e por e-mail na última hora, com limites configuráveis.
- Configuração: validade do link e limites de alerta.
- **Auditoria** (`/admin/auditoria`): toda consulta e ação do administrador, acessos negados, trocas de senha e bloqueios.
- Só o perfil Administrador acessa (usuário comum: 403; sem login: vai para o login).

### Critérios de aceite
| Código | Critério | Testes |
|---|---|---|
| CA1 | O link chega por e-mail e deixa de funcionar depois de **15 minutos** | CA1 (×2), TS01 |
| CA2 | O link funciona uma única vez | CA2, TS02, TS21 |
| CA3 | Depois da troca, o usuário fica logado sem passar pela tela de login | CA3, TS11 |
| CA4 | As sessões abertas em outros dispositivos são encerradas | CA4, TS12 |
| CA5 | A resposta é a mesma para e-mail cadastrado e não cadastrado | CA5, TS05, TS06 |
| CA6 | O administrador vê todos os pedidos com status correto, e um usuário comum não acessa essa tela | CA6 (×2), TS15, TS16, Item 4 |

**Resultado:** 54/54 testes passando (`npm test`) e fluxo completo validado no navegador.

### Decisões registradas
| # | Decisão | Motivo |
|---|---|---|
| D01 | Validade do link: **15 min** (era 30) | Pedido do P2 |
| D02 | Node.js sem dependências externas | Menos superfície de ataque e nada a instalar |
| D03 | Em desenvolvimento, e-mails vão para a tabela `outbox`; **SMTP real pendente** | Permite testar o fluxo inteiro sem servidor de e-mail |
| D04 | Aceitar `Origin: null` nos POSTs, mantendo token CSRF + `SameSite=Strict` | Com `no-referrer` o Chrome envia `Origin: null`; sem isso nenhum formulário funcionava (achado no teste no navegador) |
| D05 | **FA07 mantida:** um pedido novo invalida os links anteriores | Decisão do usuário (P8): só o link mais recente pode valer. A IA tinha mudado essa regra sozinha no P6, e o usuário reverteu. O risco de alguém pedir links em nome da vítima para derrubar o dela fica limitado por D06 e pela RN05 |
| D06 | Intervalo de 1 min entre e-mails (RN13) | Reduz o envio em massa de e-mails para a vítima e impede que pedidos repetidos derrubem o link dela no primeiro minuto. Com a RN05, um atacante gera no máximo 3 links em 15 min |
| D07 | Token em cookie `SameSite=Lax` (não `Strict`) | O link vem do e-mail (outro site); com `Strict` o cookie não chegaria no redirecionamento |
| D08 | "Não fui eu" bloqueia a conta e exige desbloqueio pelo administrador; o GET só mostra confirmação | Leitores de link de e-mail (antivírus) abrem links sozinhos; o bloqueio só acontece com o clique do usuário |
| D09 | E-mail de terceiros mascarado + hash para busca e limites | LGPD sem perder a investigação pelo administrador |
| D10 | Prazos de retenção da RN18 | LGPD: guardar IP e navegador só pelo tempo necessário |
| D11 | Proxy confiável por lista de IPs (`TRUSTED_PROXIES`) | Sem isso, atrás de proxy todos os usuários têm o mesmo IP, e qualquer um forja o IP sem proxy |
| D12 | Limites no banco, não em memória | Reiniciar o servidor zerava a proteção contra força bruta |
| D13 | Caixa de e-mail de desenvolvimento desligada por padrão e recusada via proxy | Atrás de proxy ela expunha os links de recuperação para a internet |
| D14 | Não implementar consulta ao Have I Been Pwned | Exige serviço externo; foi usada uma lista local de senhas comuns |

---

## E3. Prompts usados na implementação

Mesmo modelo e data do E1. Transcrição exata.

### P3 — Primeira ordem de implementação · ❌ interrompido pelo usuário

```text
implemente a RF com  base aos critérios de aceite

* [ ] O link chega por e-mail e deixa de funcionar depois de 30 minutos.
* [ ] O link funciona uma única vez.
* [ ] Depois da troca, o usuário fica logado sem passar pela tela de login.
* [ ] As sessões abertas em outros dispositivos são encerradas.
* [ ] A resposta é a mesma para e-mail cadastrado e não cadastrado.
* [ ] O administrador vê todos os pedidos com status correto, e um usuário comum não consegue acessar essa tela.

faça os teste de segurança , e  teste o fluxo completo da RF
```

**O que aconteceu:** o modelo só chegou a verificar as ferramentas (Node 24, Python 3.14) e o usuário interrompeu. Os critérios enviados ainda diziam **30 minutos**, em conflito com a RN01 do P2.

### P4 — Ordem de implementação corrigida · ✅ usado

```text
implemente a RF com  base aos critérios de aceite

* [ ] O link chega por e-mail e deixa de funcionar depois de 15 minutos.
* [ ] O link funciona uma única vez.
* [ ] Depois da troca, o usuário fica logado sem passar pela tela de login.
* [ ] As sessões abertas em outros dispositivos são encerradas.
* [ ] A resposta é a mesma para e-mail cadastrado e não cadastrado.
* [ ] O administrador vê todos os pedidos com status correto, e um usuário comum não consegue acessar essa tela.

faça os teste de segurança , e  teste o fluxo completo da RF
```

**Resultado:** aplicação + 31 testes (CA1–CA6, TS01–TS21) + fluxo validado no navegador.

### P5 — Revisão · ✅ usado

```text
quais erros ainda tem na RF que não foi implementado a correção
```

**Resultado:** 2 itens críticos, 4 altos, 5 médios e 5 baixos.

### P6 — Correções · ✅ usado

```text
da parte critica faça a correção da 2 e da alto ,médio e baixo , faça todas as correções e
```

**Resultado:** corrigidos o crítico 2, os altos 3–6, os médios 7–11 e os baixos. O prompt termina incompleto ("…e"); foi interpretado como "todas as correções, exceto o crítico 1 (SMTP)". 54 testes.

> ⚠️ Na correção do item 7, a IA **mudou a regra FA07 do requisito sem perguntar** (um pedido novo deixou de invalidar os links anteriores). Isso foi revertido no P8.

### P8 — Reverter a mudança da FA07 · ✅ usado

```text
| S8 | Um pedido novo **invalida os links anteriores** | Não | ❌ **Rejeitada depois**: na revisão (P5) viu-se que um atacante podia derrubar o link da vítima  faça a correção isso não foi rejeitado se caso for feito um pedido novo tem que invalidar o link anterior
```

**Resultado:** código voltou à regra original (um pedido novo invalida os links anteriores, motivo "substituído por um novo pedido"). Ficou mantido o intervalo mínimo de 1 min (RN13), que impede pedidos repetidos de derrubarem o link da vítima no primeiro minuto. Testes TS10 e Item 7 reescritos; 54/54 passando.

### Tentativas que falharam durante a implementação

| # | Prompt | Falha | Causa | Correção |
|---|---|---|---|---|
| F1 | P3 | Interrompido | Critério com 30 min em conflito com a RN01 | Reenviado como P4 |
| F2 | P4 | 1ª execução: 30/31 testes; **CA6 falhou** | Bug real: ao trocar a senha, pedidos já expirados viravam "Invalidado" | Invalidar só pedidos ainda válidos |
| F3 | P4 | No navegador, **todo formulário dava 403** ("Origem inválida") | Com `no-referrer` o Chrome manda `Origin: null`, e os testes automáticos não simulavam isso | Decisão D04 + teste novo |
| F4 | P6 | `npm test` **travou** (timeout de 400 s) | No Windows, o teste do item 6 tentou apagar o banco antes de fechá-lo (EPERM); o servidor ficou aberto | Fechar o banco antes de apagar; regra no AGENTS.md |
| F5 | P6 | 5 testes falharam | Testes desatualizados ou errados: TS09 esperava 200 (agora há redirecionamento); ID errado na paginação; regex recusava exatamente 900 s; sessão do admin expirou ao avançar 25 h; banco aberto (F4) | Testes corrigidos; o código não tinha erro |
| F6 | P6 | Validação no navegador: e-mail não cadastrado **antigo sem máscara** | A migração não tratava registros anteriores | Migração mascara os antigos (com teste) |
| F7 | P6 | Botão "Bloquear minha conta" com pouco contraste no modo escuro | Texto branco sobre rosa claro | Cor do texto ajustada |
| F8 | P6 | `fetch` no navegador falhou ao conferir a página | Esperado: a CSP bloqueia qualquer requisição feita por script | Conferido lendo a página |
| F9 | P6 | A IA **mudou a regra FA07** do requisito por conta própria | Ao corrigir um risco de segurança (item 7), a IA trocou a regra em vez de perguntar | Usuário rejeitou no P8; regra original restaurada; nova regra no AGENTS.md: mudança de requisito só com aprovação humana |

---

## E4. Skills, subagentes e MCPs utilizados

| Tipo | Nome | Arquivo de definição | Uso | Motivo |
|---|---|---|---|---|
| Skill | **Nenhuma** | — | — | Nenhuma skill disponível cobria a tarefa (as de documentos geram .docx/.pdf/.xlsx, que não foram pedidos) |
| Subagente | **Nenhum** | — | — | O trabalho era sequencial e cabia em uma sessão; subagentes só seriam usados a pedido |
| MCP | **Claude Browser** (navegador embutido do app) | Embutido no Claude desktop; o servidor que ele abre está em [`.claude/launch.json`](.claude/launch.json) (`npm run dev`, porta 3000) | `preview_start`/`preview_stop`/`preview_logs`, `browser_batch`, `find`, `get_page_text`, `javascript_tool`, capturas de tela | Testar o fluxo completo num navegador real, como pedido no P4. Achou a falha F3, que os testes automáticos não pegavam, e a F6 |
| MCP | **ccd_turn** (`update_plan`) | Embutido no Claude desktop | Lista de tarefas mostrada abaixo de cada resposta | Mostrar o progresso ao usuário |
| Ferramenta | `ToolSearch` → `TaskStop` | Embutida no Claude Code | Carregar e usar o `TaskStop` | Parar o `npm test` travado (F4) |
| Ferramentas | `Bash`, `Write`, `Edit`, `Glob` | Embutidas no Claude Code | Rodar `node`/`npm test`, criar e editar arquivos, procurar AGENTS.md/CLAUDE.md | Implementação e testes |

MCPs conectados mas **não usados**: `claude-artifacts` (publicação de páginas), Claude Docs, Claude in Chrome, computer-use.

---

## E5. AGENTS.md / CLAUDE.md antes e depois do RF-27

### Antes do RF-27

**Não existiam.** Uma busca por `AGENTS.md` e `CLAUDE.md` no projeto, em 2026-12-04, não achou nenhum arquivo. Se a equipe mantém esses arquivos em outro repositório, cole aqui a versão anterior para registro.

### Depois do RF-27

Dois arquivos na raiz do projeto: [`CLAUDE.md`](CLAUDE.md) só importa o [`AGENTS.md`](AGENTS.md), para existir uma única fonte de instruções para qualquer ferramenta de IA.

**`CLAUDE.md`**

~~~markdown
# CLAUDE.md

As instruções do projeto ficam em AGENTS.md (um arquivo só, para qualquer ferramenta de IA):

@AGENTS.md
~~~

**`AGENTS.md`**

~~~markdown
# AGENTS.md — instruções para agentes de IA (e pessoas) neste projeto

> Criado no RF-27 (Recuperação de Acesso), em 2026-12-04. Antes do RF-27 o projeto não tinha AGENTS.md nem CLAUDE.md.

## Projeto
Sistema web com autenticação e recuperação de senha. Node.js ≥ 22.13, **sem dependências externas**
(`node:http`, `node:sqlite`, `node:crypto`, `node:test`). Interface e mensagens em **português do Brasil**.

## Comandos
- `npm run dev` — servidor em http://localhost:3000 com a caixa de e-mail de desenvolvimento (`/dev/caixa-de-email`)
- `npm start` — servidor sem a caixa de e-mail de desenvolvimento
- `npm test` — todos os testes (`test/*.test.js`). **Rode antes de dizer que algo está pronto.**
- Usuários de teste: `src/seed.js` (nunca use essas senhas fora de desenvolvimento)

## Onde fica cada coisa
- `src/app.js` — rotas e regras de negócio · `src/security.js` — hash, tokens, política de senha, limitador
- `src/views.js` — HTML · `src/db.js` — esquema + migrações · `src/config.js` — prazos, limites, retenção
- `test/aceitacao.test.js` (CA), `test/seguranca.test.js` (TS), `test/correcoes.test.js` (correções da revisão)

## Regras obrigatórias de segurança
1. **Segredos só em hash:** senha (scrypt), token de recuperação, token "Não fui eu" e id de sessão (SHA-256). Nunca em texto puro no banco.
2. **Logs e auditoria nunca recebem** token, senha, hash de token ou cookie. Há teste (TS14) que verifica isso.
3. **SQL sempre parametrizado** (`db.prepare(...).run(?, ?)`). Nunca concatene entrada do usuário no SQL.
4. **Todo texto vindo do usuário passa por `esc()`** antes de ir para o HTML. CSV passa pela neutralização de fórmulas.
5. **Todo POST exige token CSRF.** O `Origin: null` é aceito porque o navegador o envia com `Referrer-Policy: no-referrer`; a proteção fica no token + `SameSite=Strict`.
6. **Links de e-mail usam `BASE_URL`**, nunca o cabeçalho `Host`.
7. **IP do cliente:** use `ctx.ip`. Ele só confia em `X-Forwarded-For` vindo de `TRUSTED_PROXIES`.
8. **Limites de tentativas ficam no banco** (`DbLimiter`), nunca em memória.
9. **Mesma resposta** (texto, status, cabeçalhos e tempo) para e-mail cadastrado e não cadastrado.
10. **LGPD:** e-mail de quem não tem cadastro só mascarado (`f***@dominio`); respeite os prazos de `retention` em `config.js`.
11. A caixa de e-mail de desenvolvimento **nunca** pode ser ligada em produção nem responder via proxy.

## Como testar
- Testes que dependem de tempo usam o relógio injetado (`now` no `createApp` / `env.advance(ms)` nos testes). Não use `setTimeout` para esperar prazos.
- Cada regra nova (RN) ou critério de aceite (CA) precisa de pelo menos um teste com o código no nome (ex.: `CA3: ...`, `TS11: ...`).
- Mudança visível na interface: valide também no navegador (`npm run dev`), porque alguns comportamentos só aparecem nele (ex.: `Origin: null` no RF-27).
- No Windows, feche o banco (`app.close()`) **antes** de apagar arquivos temporários de teste, ou o teste trava com EPERM.

## Mudanças de regra
**Nunca mude uma regra do requisito (FA, RN, CA) por conta própria**, nem para corrigir um risco de segurança. Pergunte antes e proponha a alternativa. No RF-27 a IA mudou a FA07 sozinha e o usuário teve de reverter. Mudança aprovada vai para o README, na seção de decisões do RF, com o motivo.

## Definição de pronto
`npm test` passando, fluxo validado no navegador quando houver tela, README atualizado com especificação, decisões, prompts e ferramentas usadas.
~~~

### O que mudou e por quê
| Regra nova no AGENTS.md | Origem no RF-27 |
|---|---|
| Rodar `npm test` antes de dizer que está pronto | Padrão adotado em todo o RF |
| Validar no navegador mudanças de tela | Falha F3 (`Origin: null`) só apareceu no navegador |
| Fechar o banco antes de apagar arquivos no Windows | Falha F4 (teste travado) |
| Relógio injetado para testes de prazo | Testes de 15 min, 90 dias e 24 h rodam em milissegundos |
| Nunca mudar regra do requisito sem aprovação humana | Falha F9: a IA mudou a FA07 sozinha e o usuário reverteu no P8 |
| Regras de segurança 1–11 | Requisitos RN01–RN19 e testes TS01–TS21 |

---

## Questões

### Questão 1 — Primeiro prompt, resposta e suposições da IA

**Prompt (P1):**

```text
faça um requisito funcional Recuperação de acesso Tem que enviar um link para a recuperação de senha com o tempo limite para fazer a alteração , depois da alteração da senha o usuário deve entrar diretamente no sistema , o administrador deve ter acesso às informações de pedidos de recuperação de senha, deve pensar em formas de testar a segurança desse RF
```

**Resposta (resumo):** a IA devolveu um RF completo:
- descrição, atores e pré-condições;
- fluxo principal com 10 passos e fluxos alternativos FA01–FA07;
- regras RN01–RN11, com o link valendo **30 minutos**;
- painel do administrador, 6 critérios de aceite e 21 testes de segurança (TS01–TS21).

No fim, avisou só uma coisa: *"Os números que escolhi (30 min, 3 pedidos a cada 15 min, 8 caracteres) são valores de referência; dá para ajustar à regra do seu projeto."*

<details>
<summary>Ver os principais trechos da resposta original</summary>

- **RN01:** O link vale por 30 minutos a partir da geração. Esse prazo pode ser configurado pelo administrador.
- **RN02:** O token pode ser usado uma única vez.
- **RN05:** Cada e-mail pode fazer no máximo 3 solicitações a cada 15 minutos, e cada IP no máximo 10 por hora.
- **RN06:** A nova senha tem no mínimo 8 caracteres, com letra maiúscula, letra minúscula, número e caractere especial. Ela não pode ser igual às 3 últimas senhas.
- **RN08:** Depois da troca, todas as sessões e tokens de "lembrar-me" anteriores são invalidados.
- **FA01:** E-mail não cadastrado → mostra a mesma mensagem e não envia nada.
- **FA07:** Usuário pede um novo link → os tokens anteriores ainda válidos são invalidados.
- **Passo 10:** O sistema envia um e-mail avisando que a senha foi alterada, com data, hora e IP.
- **Painel:** usuário/e-mail (não cadastrados aparecem como "não cadastrado"), data, IP, navegador, status, data e IP da utilização; filtros; ações de invalidar token, bloquear a recuperação de um usuário e exportar CSV; alertas de volume anormal.
- **Critérios de aceite:** os 6 que depois viraram o P4, com "30 minutos".
- **Testes TS01–TS21:** expiração, reuso, adulteração, força bruta, enumeração (mensagem e tempo), limite de pedidos, Host Header Injection, vazamento por Referer, session fixation, encerramento de sessões, hash no banco, logs, controle de acesso, IDOR, SQL injection/XSS, CSRF, HTTPS, política de senha e concorrência.
</details>

**Suposições que a IA fez** (o P1 não dizia nada sobre elas) **e o que foi feito com cada uma:**

| # | Suposição da IA | Avisou? | Decisão | Onde ficou |
|---|---|---|---|---|
| S1 | Prazo do link de **30 minutos** | Sim, como "valor de referência" | ❌ **Rejeitada**: mudada para 15 min no P2 | RN01, CA1, D01 |
| S2 | Limite de 3 pedidos por e-mail em 15 min e 10 por IP por hora | Sim | ✅ Aceita | RN05 |
| S3 | Mínimo de 8 caracteres na senha | Sim | ✅ Aceita (depois reforçada) | RN06 |
| S4 | O link é enviado **por e-mail** (o P1 só dizia "enviar um link") | Não | ✅ Aceita | CA1 |
| S5 | O link vale **uma única vez** | Não | ✅ Aceita | RN02, CA2 |
| S6 | Resposta **igual** para e-mail cadastrado e não cadastrado (anti-enumeração) | Não | ✅ Aceita | CA5 |
| S7 | Trocar a senha **encerra as sessões em outros dispositivos** (o P1 só pedia "entrar diretamente") | Não | ✅ Aceita | RN08, CA4 |
| S8 | Um pedido novo **invalida os links anteriores** | Não | ✅ **Aceita**: só o link mais recente vale. A IA mudou essa regra sozinha no P6, e o usuário **reverteu** no P8 | FA07, D05 |
| S9 | O painel registra também **e-mails não cadastrados**, com IP e navegador, **sem prazo** de guarda | Não | ⚠️ **Aceita com mudança**: e-mail mascarado e prazos de retenção (LGPD) | RN17, RN18, D09, D10 |
| S10 | O administrador também **age** (invalidar, bloquear, exportar CSV, alertas), e não só consulta | Não | ✅ Aceita | Painel |
| S11 | Regras de senha além do mínimo: maiúscula, minúscula, número, especial, diferente das 3 últimas | Não (só os 8 caracteres foram avisados) | ✅ Aceita e ampliada (senhas comuns, nome/e-mail) | RN06 |
| S12 | Envio de e-mail **avisando que a senha foi alterada** | Não | ✅ Aceita e ampliada (link "Não fui eu") | RN14, FA10 |
| S13 | O sistema roda **sem proxy reverso** na frente (a IA nem citou o assunto) | Não | ❌ **Rejeitada depois**: gerou os itens 2 (crítico) e 3 (alto) da revisão | RN19, D11, D13 |

> **Observação honesta:** só a S1 foi revisada de propósito por uma pessoa (no P2). As outras foram aceitas **sem discussão**: entraram nos critérios de aceite do P4 do jeito que a IA escreveu. As suposições S9 e S13 só mudaram porque, no P5, a própria IA foi mandada revisar o trabalho. A S8 mostra o risco contrário: na revisão, a IA mudou uma regra do requisito sem perguntar, e só uma pessoa, ao ler o README (P8), percebeu e reverteu.

---

### Questão 2 — Informação do projeto que a IA não tinha como saber

**Informação:** o **volume esperado de pedidos de recuperação**, ou seja, quantos registros o painel do administrador precisa mostrar.

**Como chegou ao contexto da IA:** **não chegou**.
- **Prompt:** nenhum prompt informou esse volume.
- **AGENTS.md:** não existia antes do RF-27.
- **Skill:** nenhuma skill foi usada.

**Erro que isso causou:**
- **A suposição:** sem saber o volume, a IA supôs que seria pequeno. Na 1ª versão, a consulta do painel tinha `LIMIT 1000` e não tinha paginação, e a IA **não avisou** disso.
- **O efeito:** a partir do pedido 1001, os mais antigos sumiam do painel e do CSV, sem aviso nenhum.
- **Critério quebrado:** isso quebrava o **CA6** (*"O administrador vê **todos** os pedidos"*).
- **Por que os testes não pegaram:** os 31 testes criavam menos de 10 pedidos, então passaram assim mesmo.

> **Correção da resposta original:** o problema **não** era a falta de critério de aceite. A exigência estava no CA6 ("vê todos os pedidos"). O que faltou foi a **informação de volume**, e por isso a IA interpretou "todos" como "até 1000".

**Como foi percebido e corrigido:**
- **Percebido:** só na revisão pedida no P5. A IA listou o problema como item 4, de nível **Alto**.
- **Corrigido:** no P6, com paginação de 50 em 50 e CSV sem limite.
- **Testado:** um teste novo usa 1.120 pedidos (`Item 4` em `test/correcoes.test.js`).

**Outro exemplo do mesmo tipo:** a **infraestrutura de produção** (se há Nginx ou outro proxy na frente) também nunca chegou ao contexto. A IA supôs que não havia proxy (S13). Isso gerou o item **crítico 2**: atrás de um proxy, a caixa de e-mail de desenvolvimento expunha todos os links de recuperação. Gerou também o item 3: todos os usuários com o mesmo IP.

**O que fazer para não repetir:** registrar no `AGENTS.md` os dados do projeto que a IA não consegue deduzir. Por exemplo: volume esperado de dados, infraestrutura (proxy, HTTPS), provedor de e-mail e a regra "toda listagem pagina".

---

### Questão 3 — Prompt que iniciou a implementação e critério de aceite entendido errado

**Prompt que iniciou a implementação (P4):** o P3 foi o primeiro envio, mas ainda dizia "30 minutos" e foi interrompido. A implementação começou de fato com o P4:

```text
implemente a RF com  base aos critérios de aceite

* [ ] O link chega por e-mail e deixa de funcionar depois de 15 minutos.
* [ ] O link funciona uma única vez.
* [ ] Depois da troca, o usuário fica logado sem passar pela tela de login.
* [ ] As sessões abertas em outros dispositivos são encerradas.
* [ ] A resposta é a mesma para e-mail cadastrado e não cadastrado.
* [ ] O administrador vê todos os pedidos com status correto, e um usuário comum não consegue acessar essa tela.

faça os teste de segurança , e  teste o fluxo completo da RF
```

**Critério entendido errado: CA1, "O link chega por e-mail".**
- **O que a IA fez:** **simulou** o e-mail. As mensagens são gravadas na tabela `outbox` do banco e aparecem na página `/dev/caixa-de-email`. Nenhum e-mail sai de verdade.
- **O que os testes verificaram:** os testes do CA1 conferem essa tabela, e não a entrega real. Por isso passaram.
- **O que a IA relatou:** no resumo do P4, informou o CA1 como **✔ cumprido**. Em produção, nenhum e-mail chegaria a ninguém.

**Como foi percebido:**
- **Não foi por uma pessoa:** no fluxo manual, o e-mail "chegava" na caixa de desenvolvimento, e parecia que estava tudo certo.
- **Foi na revisão do P5:** a IA listou o problema como item **crítico 1** ("o e-mail não é enviado de verdade, o CA1 falha em produção").
- **Situação atual:** continua **pendente**. Ficou fora do P6 por decisão do usuário.

**Segundo exemplo: CA3, "fica logado sem passar pela tela de login".**
- **O problema:** no P4, os 31 testes automáticos passaram, mas no Chrome **nenhum formulário funcionava**. Todos davam 403, por causa do `Origin: null` (falha F3).
- **Como foi percebido:** só no **teste manual no navegador**, porque os testes automáticos não simulavam esse comportamento do Chrome.
- **Correção:** foi feita na hora (decisão D04).

---

### Questão 4 — Caminho do RF-27, do requisito ao merge

```mermaid
flowchart TD
    A["1. Ideia do requisito<br/>👤 Humano (P1)"] --> B["2. Especificação: FA, RN, CA, TS<br/>🤖 IA"]
    B --> C{"Revisão humana<br/>👤 só a RN01 (P2)"}
    C --> D["3. Critérios de aceite enviados<br/>👤 Humano (P3 ❌ 30 min → P4)"]
    D --> E["4. Código: 1.474 linhas<br/>🤖 IA"]
    E --> F["5. Testes automáticos: 31<br/>🤖 IA escreve e roda"]
    F --> G["6. Teste no navegador<br/>🤖 IA (achou a F3)"]
    G --> H["7. Revisão de erros<br/>🤖 IA revisa o próprio trabalho (P5)"]
    H --> I["8. Escolha do que corrigir<br/>👤 Humano (P6: tudo menos o SMTP)"]
    I --> J["9. Correções + testes: 54<br/>🤖 IA (alterou 5 testes que falharam, F5)"]
    J --> K["10. Validação no navegador<br/>🤖 IA"]
    K --> L["11. Documentação: README, AGENTS.md<br/>🤖 IA (P7) + 👤 humano editou o README"]
    L --> R{"12. Revisão das respostas (P8)<br/>👤 Humano rejeita a mudança da FA07<br/>🤖 IA restaura a regra + 54 testes"}
    R --> M["13. Cópia para evidencias/RF-27<br/>⚙️ App"]
    M -.-> N["14. Merge<br/>❌ NÃO HOUVE: sem Git, sem PR, sem revisão de código, sem CI"]
```

| Etapa | Quem fez | Revisão humana | Teste automático |
|---|---|---|---|
| 1. Ideia do requisito | 👤 Humano | — | — |
| 2. Especificação (FA, RN, CA, TS) | 🤖 IA | ⚠️ Parcial: só a RN01 | — |
| 3. Critérios de aceite enviados para implementar | 👤 Humano | ⚠️ O P3 saiu com 30 min e precisou ser reenviado | — |
| 4. Código (1.474 linhas) | 🤖 IA | ❌ Sem revisão registrada | ✅ Sim, mas com testes da própria IA |
| 5. Testes (31 e depois 54, 1.177 linhas) | 🤖 IA | ❌ Sem revisão registrada | ✅ Rodados pela IA |
| 6 e 10. Teste no navegador | 🤖 IA | ❌ Sem conferência registrada | — |
| 7. Revisão de erros | 🤖 IA (auto-revisão) | ⚠️ O humano pediu a revisão; não há registro de que conferiu os achados | — |
| 8. Escolha das correções | 👤 Humano | ✅ Decidiu o que corrigir | — |
| 9. Correções | 🤖 IA | ❌ Sem revisão registrada | ✅ 54 testes |
| 11. Documentação | 🤖 IA | ✅ O humano editou o README | — |
| 12. Revisão das respostas (P8) | 👤 Humano | ✅ **Rejeitou a mudança da FA07** feita pela IA; regra original restaurada | ✅ 54 testes |
| 14. Merge | — | ❌ **Não houve**: o projeto não está em Git, não houve PR, revisão de código nem CI | ❌ |

**Etapas em que a IA trabalhou sem ninguém conferir depois:**
1. **Código e testes (etapas 4, 5 e 9):** o mesmo agente escreveu o código **e** os testes que o aprovam. Os testes automáticos rodaram, mas não são uma conferência independente: se a IA entende um critério errado, ela escreve o teste errado do mesmo jeito. Foi o que aconteceu com o CA1 (Questão 3) e com o CA6 (Questão 2).
2. **Testes alterados na falha F5:** quando 5 testes falharam no P6, a própria IA concluiu que "o erro era do teste, não do código" e mudou os testes. Não há registro de que alguém conferiu essa conclusão.
3. **Decisões de segurança D04 a D14:** por exemplo, aceitar `Origin: null` nos formulários (D04) e o tipo de cookie do token (D07). Foram tomadas e aplicadas pela IA e só registradas no README depois, sem aprovação registrada de uma pessoa. A **única** que uma pessoa revisou foi a mudança da FA07 (D05): ela foi **rejeitada** no P8. Isso mostra que essa revisão era necessária, e que ela só aconteceu porque o usuário leu a documentação.
4. **Regras além da RN01:** RN02–RN19 entraram no sistema sem revisão humana.

**O que faltou para existir um merge com revisão:** colocar o projeto em **Git**, abrir um **Pull Request** com revisão de código por uma pessoa, rodar `npm test` em **CI** a cada push e ter uma pessoa aprovando as decisões D04–D14 e qualquer mudança de regra do requisito **antes** de ela ir para o código (no RF-27, a mudança da FA07 só foi barrada depois de implementada).

---

## Pendências
- **Envio real de e-mail (crítico 1):** trocar `createOutboxMailer` por um envio SMTP com a mesma interface `send({ to, subject, text })`. Sem isso, em produção os e-mails ficam só na tabela `outbox`.
- O link original (com token) ainda aparece **uma vez** no log de acesso do proxy, no primeiro clique. O risco é baixo porque o link é de uso único e vale 15 min.
