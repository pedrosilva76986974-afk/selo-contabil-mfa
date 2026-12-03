// Cria uma conta de teste por perfil, com senha aleatória, e grava as credenciais em contas-teste.local.md.
// Lição herdada do Protech: o arquivo é gravado ANTES de criar as contas, para a senha nunca se perder.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { abrirBanco } = require('../src/banco');
const { hashSenha } = require('../src/seguranca');

const CONTAS = [
  { email: 'auxiliar@escritorio.test', nome: 'Ana Auxiliar', perfil: 'auxiliar' },
  { email: 'folha@escritorio.test', nome: 'Bruno da Folha', perfil: 'analista_folha' },
  { email: 'socio@escritorio.test', nome: 'Carla Sócia', perfil: 'socio' },
];

const db = abrirBanco();
const existentes = db.prepare('SELECT COUNT(*) AS n FROM usuario').get().n;
if (existentes > 0 && !process.argv.includes('--forcar')) {
  console.log(`O banco já tem ${existentes} conta(s). Use "npm run semear -- --forcar" para apagar tudo e recriar.`);
  process.exit(0);
}

const senhas = CONTAS.map(() => crypto.randomBytes(12).toString('base64url'));
const arquivo = process.env.COFRE_CREDENCIAIS || path.join(__dirname, '..', 'contas-teste.local.md');
const linhas = [
  '# Contas de teste (não versionar)',
  '',
  'Geradas por `npm run semear`. No primeiro login, cada conta cadastra o segundo fator.',
  '',
  '| Perfil | E-mail | Senha |',
  '| --- | --- | --- |',
  ...CONTAS.map((c, i) => `| ${c.perfil} | ${c.email} | \`${senhas[i]}\` |`),
  '',
];
fs.writeFileSync(arquivo, linhas.join('\n'), 'utf8');

db.exec('DELETE FROM usuario; DELETE FROM auditoria;');
const inserir = db.prepare('INSERT INTO usuario (email, nome, perfil, hash_senha, criado_em) VALUES (?,?,?,?,?)');
CONTAS.forEach((c, i) => inserir.run(c.email, c.nome, c.perfil, hashSenha(senhas[i]), Date.now()));
db.close();
console.log(`${CONTAS.length} contas criadas. Credenciais em ${arquivo}`);
