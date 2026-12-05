import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function ensureColumn(db, table, column, definition) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}

export function openDb(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'usuario' CHECK (role IN ('usuario', 'admin')),
      recovery_blocked_until INTEGER NOT NULL DEFAULT 0,
      locked_at INTEGER,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS password_history (
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    -- O id da sessão é guardado só como hash (SHA-256)
    CREATE TABLE IF NOT EXISTS sessions (
      id_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      ip TEXT,
      user_agent TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

    -- Pedidos de recuperação. O token é guardado só como hash (RN04).
    -- status: pendente | utilizado | expirado | invalidado | bloqueado | sem_cadastro
    -- email: e-mail do usuário; para endereço NÃO cadastrado, só a versão mascarada (LGPD)
    -- email_hash: SHA-256 do e-mail digitado (para limites e busca exata)
    CREATE TABLE IF NOT EXISTS reset_requests (
      id INTEGER PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      email TEXT NOT NULL,
      email_hash TEXT,
      token_hash TEXT UNIQUE,
      status TEXT NOT NULL,
      reason TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      used_at INTEGER,
      req_ip TEXT,
      req_ua TEXT,
      used_ip TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_reset_ip ON reset_requests(req_ip, created_at);
    CREATE INDEX IF NOT EXISTS idx_reset_user ON reset_requests(user_id, status);
    CREATE INDEX IF NOT EXISTS idx_reset_created ON reset_requests(created_at);

    -- Tokens do link "Não fui eu" (e-mail de senha alterada)
    CREATE TABLE IF NOT EXISTS alert_tokens (
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      token_hash TEXT UNIQUE NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      used_at INTEGER
    );

    -- Tentativas para os limitadores (persistem entre reinícios; chave em hash)
    CREATE TABLE IF NOT EXISTS rate_events (
      id INTEGER PRIMARY KEY,
      key_hash TEXT NOT NULL,
      ts INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rate_key ON rate_events(key_hash, ts);

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY,
      actor_user_id INTEGER,
      action TEXT NOT NULL,
      details TEXT,
      ip TEXT,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);

    -- Caixa de saída de e-mails (em desenvolvimento substitui o SMTP)
    CREATE TABLE IF NOT EXISTS outbox (
      id INTEGER PRIMARY KEY,
      to_addr TEXT NOT NULL,
      subject TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  // Migração de bancos criados pela versão anterior
  ensureColumn(db, 'users', 'locked_at', 'INTEGER');
  ensureColumn(db, 'reset_requests', 'email_hash', 'TEXT');
  db.exec('CREATE INDEX IF NOT EXISTS idx_reset_email_hash ON reset_requests(email_hash, created_at)');
  const pending = db.prepare('SELECT id, email FROM reset_requests WHERE email_hash IS NULL').all();
  const fill = db.prepare('UPDATE reset_requests SET email_hash = ? WHERE id = ?');
  for (const r of pending) fill.run(crypto.createHash('sha256').update(r.email).digest('hex'), r.id);
  // LGPD: e-mails de terceiros (não cadastrados) gravados pela versão anterior passam a ficar mascarados.
  // O hash acima foi calculado antes, então a busca exata no painel continua funcionando.
  const unmasked = db.prepare("SELECT id, email FROM reset_requests WHERE user_id IS NULL AND email NOT LIKE '%***@%'").all();
  const mask = db.prepare('UPDATE reset_requests SET email = ? WHERE id = ?');
  for (const r of unmasked) {
    const at = r.email.lastIndexOf('@');
    mask.run(at < 0 ? '***' : `${r.email.slice(0, 1)}***${r.email.slice(at)}`, r.id);
  }

  return db;
}

export function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}
