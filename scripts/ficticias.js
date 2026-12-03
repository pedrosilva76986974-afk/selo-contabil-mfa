// Acrescenta contas fictícias de um escritório contábil, sem apagar as existentes.
// As senhas são gravadas em contas-ficticias.local.md ANTES de criar as contas.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { abrirBanco } = require('../src/banco');
const { hashSenha } = require('../src/seguranca');

const CONTAS = [
  { email: 'diego.auxiliar@escritorio.test', nome: 'Diego Martins', perfil: 'auxiliar' },
  { email: 'elisa.auxiliar@escritorio.test', nome: 'Elisa Rocha', perfil: 'auxiliar' },
  { email: 'fabio.fiscal@escritorio.test', nome: 'Fábio Nunes', perfil: 'auxiliar' },
  { email: 'gabriela.folha@escritorio.test', nome: 'Gabriela Lima', perfil: 'analista_folha' },
  { email: 'heitor.folha@escritorio.test', nome: 'Heitor Souza', perfil: 'analista_folha' },
  { email: 'isabel.socia@escritorio.test', nome: 'Isabel Prado', perfil: 'socio' },
];

const db = abrirBanco();
const existe = db.prepare('SELECT 1 FROM usuario WHERE email = ?');
const novas = CONTAS.filter((c) => !existe.get(c.email));
if (novas.length === 0) {
  console.log('As contas fictícias já existem. Senhas em contas-ficticias.local.md.');
  process.exit(0);
}

const senhas = novas.map(() => crypto.randomBytes(12).toString('base64url'));
const arquivo = process.env.COFRE_CREDENCIAIS_FICTICIAS || path.join(__dirname, '..', 'contas-ficticias.local.md');
const linhas = [
  '# Contas fictícias (não versionar)',
  '',
  'Geradas por `npm run ficticias`. No primeiro login, cada conta cadastra o segundo fator.',
  '',
  '| Nome | Perfil | E-mail | Senha |',
  '| --- | --- | --- | --- |',
  ...novas.map((c, i) => `| ${c.nome} | ${c.perfil} | ${c.email} | \`${senhas[i]}\` |`),
  '',
];
fs.appendFileSync(arquivo, linhas.join('\n'), 'utf8');

const inserir = db.prepare('INSERT INTO usuario (email, nome, perfil, hash_senha, criado_em) VALUES (?,?,?,?,?)');
novas.forEach((c, i) => inserir.run(c.email, c.nome, c.perfil, hashSenha(senhas[i]), Date.now()));
db.close();
console.log(`${novas.length} contas criadas. Credenciais em ${arquivo}`);
