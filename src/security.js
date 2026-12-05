import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { SENHAS_COMUNS } from './senhas-comuns.js';

const scryptAsync = promisify(crypto.scrypt);
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

// RN07: senha guardada com hash forte (scrypt + salt aleatório)
export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(password, salt, 64, SCRYPT);
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}

export async function verifyPassword(password, stored) {
  try {
    const [alg, salt, key] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(key, 'base64');
    const actual = await scryptAsync(String(password), Buffer.from(salt, 'base64'), 64, SCRYPT);
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

let dummyHash;
// Usado no login de e-mail inexistente, para o tempo de resposta ser igual
export async function getDummyHash() {
  dummyHash ??= await hashPassword(crypto.randomBytes(16).toString('hex'));
  return dummyHash;
}

export const sha256 = (value) => crypto.createHash('sha256').update(String(value)).digest('hex');

// RN03: 256 bits de um gerador criptograficamente seguro
export const randomToken = () => crypto.randomBytes(32).toString('base64url');
export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const LEET = { '@': 'a', 4: 'a', 0: 'o', 1: 'i', '!': 'i', 3: 'e', $: 's', 5: 's', 7: 't' };
const stripAccents = (s) => s.normalize('NFD').replace(/[̀-ͯ]/g, '');
const lettersOnly = (s) => stripAccents(s).replace(/[^a-z]/g, '');

// Variações da senha reduzida às letras, para comparar com a lista de senhas comuns
function baseWords(password) {
  const lower = password.toLowerCase();
  const trimmed = lower.replace(/^[^a-z@$]+/, '').replace(/[^a-z]+$/, '');
  const leet = (s) => s.replace(/[@401!3$57]/g, (c) => LEET[c]);
  return new Set([lettersOnly(lower), lettersOnly(trimmed), lettersOnly(leet(trimmed))]);
}

const SEQUENCES = ['0123456789', '9876543210', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
function hasObviousSequence(lower) {
  for (const seq of SEQUENCES) {
    for (let i = 0; i + 4 <= seq.length; i++) if (lower.includes(seq.slice(i, i + 4))) return true;
  }
  return /(.)\1{3,}/.test(lower);
}

// RN06: política de senha (+ senhas comuns e dados pessoais)
export function checkPolicy(password, { name = '', email = '' } = {}) {
  const pw = typeof password === 'string' ? password : '';
  const errors = [];
  if (pw.length < 8) errors.push('A senha precisa ter no mínimo 8 caracteres.');
  if (pw.length > 128) errors.push('A senha pode ter no máximo 128 caracteres.');
  if (!/[A-Z]/.test(pw)) errors.push('A senha precisa ter uma letra maiúscula.');
  if (!/[a-z]/.test(pw)) errors.push('A senha precisa ter uma letra minúscula.');
  if (!/[0-9]/.test(pw)) errors.push('A senha precisa ter um número.');
  if (!/[^A-Za-z0-9]/.test(pw)) errors.push('A senha precisa ter um caractere especial.');
  if (errors.length) return errors;

  const lower = pw.toLowerCase();
  const words = baseWords(pw);
  if ([...words].some((w) => SENHAS_COMUNS.has(w) || w.length < 3)) {
    errors.push('Essa senha é muito comum ou fácil de adivinhar. Escolha outra.');
  }
  if (hasObviousSequence(lower)) errors.push('A senha não pode ter sequências óbvias (1234, abcd, qwer) ou caracteres repetidos.');
  const personal = [
    ...stripAccents(String(name).toLowerCase()).split(/[^a-z]+/),
    lettersOnly(String(email).toLowerCase().split('@')[0] || ''),
  ].filter((p) => p.length >= 4);
  const pwLetters = lettersOnly(lower);
  if (personal.some((p) => pwLetters.includes(p))) errors.push('A senha não pode conter seu nome ou seu e-mail.');
  return errors;
}

// Limitador de tentativas guardado no banco: sobrevive a reinícios e vale para
// todas as instâncias que usam o mesmo banco. A chave (IP/e-mail) é guardada em hash.
export class DbLimiter {
  constructor(db, now) {
    this.now = now;
    this.countStmt = db.prepare('SELECT COUNT(*) AS c FROM rate_events WHERE key_hash = ? AND ts > ?');
    this.addStmt = db.prepare('INSERT INTO rate_events (key_hash, ts) VALUES (?, ?)');
  }
  count(key, windowMs) {
    return this.countStmt.get(sha256(key), this.now() - windowMs).c;
  }
  add(key) {
    this.addStmt.run(sha256(key), this.now());
  }
}
