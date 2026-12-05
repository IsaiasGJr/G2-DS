import http from 'node:http';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { createApp, createUser } from '../src/app.js';

export const BASE = 'http://localhost:3000';
export const MIN = 60_000;
export const HOUR = 60 * MIN;
export const DAY = 24 * HOUR;
export const PW = { admin: 'Admin#Teste2026', ana: 'Ana#Teste2026', bruno: 'Bruno#Teste2026' };
export const NEW_PW = 'Girassol#Azul2026';
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Cliente HTTP com "pote de cookies": cada instância simula um navegador/dispositivo
export class Client {
  constructor(port, { ua = 'rf-testes', headers = {} } = {}) {
    this.port = port;
    this.ua = ua;
    this.baseHeaders = headers;
    this.jar = new Map();
  }
  request(method, path, { form, headers = {}, rawBody, contentType } = {}) {
    const h = { 'user-agent': this.ua, ...this.baseHeaders, ...headers };
    if (this.jar.size && !('cookie' in h)) h.cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    let body = rawBody;
    if (form) {
      body = new URLSearchParams(form).toString();
      h['content-type'] = 'application/x-www-form-urlencoded';
    }
    if (contentType) h['content-type'] = contentType;
    if (body !== undefined) h['content-length'] = Buffer.byteLength(body);
    return new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: this.port, method, path, headers: h }, (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { data += c; });
        res.on('end', () => {
          for (const c of res.headers['set-cookie'] || []) {
            const kv = c.split(';')[0];
            const i = kv.indexOf('=');
            const k = kv.slice(0, i);
            if (/max-age=0/i.test(c)) this.jar.delete(k);
            else this.jar.set(k, kv.slice(i + 1));
          }
          resolve({ status: res.statusCode, headers: res.headers, text: data });
        });
      });
      req.on('error', reject);
      if (body !== undefined) req.write(body);
      req.end();
    });
  }
  get(path, opts) {
    return this.request('GET', path, opts);
  }
  // GET seguindo um redirecionamento interno (como o navegador ao abrir o link do e-mail)
  async open(path, opts) {
    const first = await this.get(path, opts);
    if ([301, 302, 303].includes(first.status) && first.headers.location?.startsWith('/')) {
      const second = await this.get(first.headers.location, opts);
      second.redirectedFrom = first;
      return second;
    }
    return first;
  }
  async post(path, form = {}, opts = {}) {
    if (!this.jar.has('csrf')) await this.get('/esqueci-senha', opts);
    return this.request('POST', path, { form: { _csrf: this.jar.get('csrf'), ...form }, ...opts });
  }
  async login(email, password, opts) {
    const r = await this.post('/login', { email, password }, opts);
    assert.equal(r.status, 303, `login de ${email} deveria funcionar (status ${r.status})`);
    return r;
  }
}

export const flush = () => new Promise((r) => setTimeout(r, 25));
export const tokenFrom = (mail) => mail.body.match(/token=([A-Za-z0-9_-]+)/)[1];
export const adminRows = (html) =>
  [...html.matchAll(/<tr data-id="(\d+)" data-status="([a-z_]+)"/g)].map((m) => ({ id: Number(m[1]), status: m[2] }));

export async function setup(overrides = {}) {
  const { users = true, clockStart = Date.parse('2026-12-04T15:00:00Z'), ...rest } = overrides;
  const clock = { t: clockStart };
  const logs = [];
  const app = createApp({
    dbFile: ':memory:',
    baseUrl: BASE,
    now: () => clock.t,
    logger: (line) => logs.push(line),
    devMailbox: false,
    ...rest,
    // nos testes o intervalo mínimo entre e-mails é 0, exceto onde o teste pede outro valor
    limits: { cooldownMs: 0, ...(rest.limits || {}) },
  });
  const ids = {};
  if (users) {
    ids.admin = await createUser(app.db, { email: 'admin@exemplo.test', name: 'Administrador', password: PW.admin, role: 'admin' }, clock.t);
    ids.ana = await createUser(app.db, { email: 'ana@exemplo.test', name: 'Ana Souza', password: PW.ana }, clock.t);
    ids.bruno = await createUser(app.db, { email: 'bruno@exemplo.test', name: 'Bruno Lima', password: PW.bruno }, clock.t);
  }
  const port = await app.listen(0);
  const env = {
    app, port, clock, logs, ids,
    client: (opts) => new Client(port, opts),
    advance: (ms) => { clock.t += ms; },
    close: () => app.close(),
    mails: (to) => app.db.prepare('SELECT * FROM outbox WHERE to_addr = ? ORDER BY id').all(to),
    lastMail: (to) => app.db.prepare('SELECT * FROM outbox WHERE to_addr = ? ORDER BY id DESC').get(to),
    requestIds: (email) => app.db.prepare('SELECT id FROM reset_requests WHERE email_hash = ? ORDER BY id').all(sha256(email)).map((r) => r.id),
    async requestReset(client, email, opts) {
      const r = await client.post('/esqueci-senha', { email }, opts);
      await flush();
      return r;
    },
    async tokenFor(email) {
      const c = new Client(port);
      await env.requestReset(c, email);
      return tokenFrom(env.lastMail(email));
    },
    // envia o token no corpo do POST (como um cliente de API faria)
    resetPassword: (client, token, pw = NEW_PW, confirm = pw) =>
      client.post('/redefinir-senha', { token, password: pw, password_confirm: confirm }),
    async adminClient() {
      const c = new Client(port);
      await c.login('admin@exemplo.test', PW.admin);
      return c;
    },
  };
  return env;
}
