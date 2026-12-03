// Ponto de entrada: abre o banco e sobe o portal.
const { abrirBanco } = require('./banco');
const { criarApp } = require('./app');

const porta = Number(process.env.PORTA || 3000);
// WebAuthn exige que a origem bata exatamente com o endereço aberto no navegador.
const origem = process.env.COFRE_ORIGEM || `http://localhost:${porta}`;
const rpID = new URL(origem).hostname;

const db = abrirBanco();
const app = criarApp({ db, rpID, origem });

setInterval(() => app.locals.limpar(), 10 * 60 * 1000).unref();
app.locals.limpar();

const servidor = app.listen(porta, () => {
  console.log(`Cofre MFA Contábil no ar em ${origem}`);
  const total = db.prepare('SELECT COUNT(*) AS n FROM usuario').get().n;
  if (total === 0) console.log('Banco sem contas. Rode "npm run semear" para criar as contas de teste.');
});

function encerrar() {
  servidor.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGINT', encerrar);
process.on('SIGTERM', encerrar);
