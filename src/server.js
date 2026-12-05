import { createApp } from './app.js';
import { seed } from './seed.js';

const devMailbox = process.argv.includes('--dev-mailbox') || process.env.DEV_MAILBOX === '1';
const app = createApp({ devMailbox });
if (await seed(app.db)) console.log('Usuários de teste criados (veja src/seed.js).');
const port = await app.listen();
console.log(`Servidor em ${app.config.baseUrl} (porta ${port})`);
if (devMailbox) {
  console.warn('ATENÇÃO: caixa de e-mail de desenvolvimento LIGADA. Os links de recuperação ficam visíveis em');
  console.warn(`${app.config.baseUrl}/dev/caixa-de-email (só acesso direto de localhost). Nunca use em produção.`);
}
if (app.config.trustedProxies.length === 0) {
  console.log('TRUSTED_PROXIES vazio: o IP de cada requisição é o da conexão. Atrás de proxy reverso, configure TRUSTED_PROXIES.');
}
