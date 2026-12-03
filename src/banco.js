// Persistência em SQLite (módulo nativo do Node), com o esquema criado na abertura.
const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');

const ESQUEMA = `
CREATE TABLE IF NOT EXISTS usuario (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  nome TEXT NOT NULL,
  perfil TEXT NOT NULL CHECK (perfil IN ('auxiliar','analista_folha','socio')),
  hash_senha TEXT NOT NULL,
  ativo INTEGER NOT NULL DEFAULT 1,
  falhas_seguidas INTEGER NOT NULL DEFAULT 0,
  bloqueado_ate INTEGER,
  totp_segredo TEXT,
  totp_pendente TEXT,
  totp_ultimo_passo INTEGER NOT NULL DEFAULT -1,
  webauthn_id_usuario TEXT,
  criado_em INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS credencial_fido2 (
  id TEXT PRIMARY KEY,
  usuario_id INTEGER NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  chave_publica BLOB NOT NULL,
  contador INTEGER NOT NULL,
  transportes TEXT,
  apelido TEXT NOT NULL,
  criada_em INTEGER NOT NULL,
  usada_em INTEGER
);
CREATE TABLE IF NOT EXISTS codigo_recuperacao (
  id INTEGER PRIMARY KEY,
  usuario_id INTEGER NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  hash TEXT NOT NULL,
  usado_em INTEGER
);
CREATE TABLE IF NOT EXISTS sessao (
  id_hash TEXT PRIMARY KEY,
  usuario_id INTEGER NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  nivel TEXT NOT NULL,
  metodo TEXT,
  csrf TEXT NOT NULL,
  desafio TEXT,
  criada_em INTEGER NOT NULL,
  ultimo_uso INTEGER NOT NULL,
  expira_em INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS dispositivo_confiavel (
  token_hash TEXT PRIMARY KEY,
  usuario_id INTEGER NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  descricao TEXT,
  expira_em INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auditoria (
  id INTEGER PRIMARY KEY,
  instante INTEGER NOT NULL,
  usuario_id INTEGER,
  email TEXT,
  evento TEXT NOT NULL,
  detalhe TEXT,
  ip TEXT,
  gravidade TEXT NOT NULL DEFAULT 'info'
);
CREATE INDEX IF NOT EXISTS ix_auditoria_instante ON auditoria(instante DESC);
CREATE INDEX IF NOT EXISTS ix_sessao_usuario ON sessao(usuario_id);
`;

function abrirBanco(arquivo = process.env.COFRE_BANCO || path.join(__dirname, '..', 'dados', 'cofre.db')) {
  if (arquivo !== ':memory:') fs.mkdirSync(path.dirname(arquivo), { recursive: true });
  const db = new DatabaseSync(arquivo);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  db.exec(ESQUEMA);
  return db;
}

/** Executa a função dentro de uma transação, desfazendo tudo em caso de erro. */
function emTransacao(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const resultado = fn();
    db.exec('COMMIT');
    return resultado;
  } catch (erro) {
    db.exec('ROLLBACK');
    throw erro;
  }
}

module.exports = { abrirBanco, emTransacao };
