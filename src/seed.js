import { createUser } from './app.js';

// Contas de TESTE para desenvolvimento local. Nunca use em produção.
export const SEED_USERS = [
  { email: 'admin@exemplo.test', name: 'Administrador', password: 'Admin#Teste2026', role: 'admin' },
  { email: 'ana@exemplo.test', name: 'Ana Souza', password: 'Ana#Teste2026', role: 'usuario' },
  { email: 'bruno@exemplo.test', name: 'Bruno Lima', password: 'Bruno#Teste2026', role: 'usuario' },
];

export async function seed(db) {
  const { c } = db.prepare('SELECT COUNT(*) AS c FROM users').get();
  if (c > 0) return false;
  for (const u of SEED_USERS) await createUser(db, u);
  return true;
}
