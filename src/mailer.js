// Em desenvolvimento, os e-mails vão para a tabela `outbox` e podem ser lidos
// em /dev/caixa-de-email. Em produção, troque por um mailer SMTP com a mesma
// interface: { send({ to, subject, text }) => Promise }.
export function createOutboxMailer(db, now) {
  const insert = db.prepare('INSERT INTO outbox (to_addr, subject, body, created_at) VALUES (?, ?, ?, ?)');
  return {
    async send({ to, subject, text }) {
      insert.run(to, subject, text, now());
    },
  };
}
