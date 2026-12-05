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
