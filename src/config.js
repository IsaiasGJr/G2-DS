const MIN = 60 * 1000;
const DAY = 24 * 60 * MIN;

const DEFAULT_LIMITS = {
  // RN05: até 3 pedidos por e-mail a cada 15 minutos
  perEmail: { max: 3, windowMs: 15 * MIN },
  // RN05: até 10 pedidos por IP por hora
  perIp: { max: 10, windowMs: 60 * MIN },
  // TS04: tentativas com token inválido por IP antes de bloquear
  badToken: { max: 10, windowMs: 15 * MIN },
  // Falhas de login por IP, qualquer conta (contra password spraying)
  loginPerIp: { max: 30, windowMs: 15 * MIN },
  // Falhas de login por conta, qualquer IP
  loginPerAccount: { max: 10, windowMs: 15 * MIN },
  // Intervalo mínimo entre dois e-mails de recuperação para o mesmo endereço
  cooldownMs: 60 * 1000,
};

const DEFAULT_RETENTION = {
  resetRequestsDays: 90, // pedidos de recuperação (IP, navegador, e-mail)
  sessionsDays: 30, // sessões encerradas
  outboxDays: 7, // caixa de e-mail de desenvolvimento
  auditDays: 365, // auditoria
};

const list = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);

export function defaultConfig(overrides = {}) {
  const port = Number(process.env.PORT) || 3000;
  const base = {
    port,
    // RN10: o link do e-mail usa SEMPRE esta URL, nunca o cabeçalho Host
    baseUrl: process.env.BASE_URL || `http://localhost:${port}`,
    dbFile: process.env.DB_FILE || 'data/app.db',
    // RN01: link vale 15 minutos (o administrador pode mudar no painel)
    tokenTtlMs: 15 * MIN,
    sessionTtlMs: 8 * 60 * MIN,
    // Validade do link "Não fui eu" do e-mail de senha alterada
    alertTokenTtlMs: 7 * DAY,
    passwordHistory: 3,
    adminPageSize: 50,
    timeZone: process.env.TZ_APP || 'America/Sao_Paulo',
    // Em produção, atrás de um proxy com TLS: FORCE_HTTPS=1
    forceHttps: process.env.FORCE_HTTPS === '1',
    // IPs dos proxies reversos confiáveis (ex.: "127.0.0.1,::1"). Só eles podem
    // informar o IP real do cliente via X-Forwarded-For.
    trustedProxies: list(process.env.TRUSTED_PROXIES),
    cookieSecure: true,
    // Caixa de e-mail de desenvolvimento: DESLIGADA por padrão.
    // Liga só com --dev-mailbox ou DEV_MAILBOX=1, e nunca com NODE_ENV=production.
    devMailbox: process.env.DEV_MAILBOX === '1',
    cleanupIntervalMs: 60 * MIN,
    now: () => Date.now(),
    logger: (line) => console.log(line),
    mailer: null,
  };
  return {
    ...base,
    ...overrides,
    limits: { ...DEFAULT_LIMITS, ...(overrides.limits || {}) },
    retention: { ...DEFAULT_RETENTION, ...(overrides.retention || {}) },
  };
}
