// Primitivas de segurança: hash de senha (scrypt), tokens aleatórios e códigos de recuperação.
const crypto = require('node:crypto');

const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const TAMANHO_CHAVE = 32;

function hashSenha(senha) {
  const sal = crypto.randomBytes(16);
  const chave = crypto.scryptSync(senha.normalize('NFKC'), sal, TAMANHO_CHAVE, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${sal.toString('base64')}$${chave.toString('base64')}`;
}

function conferirSenha(senha, armazenado) {
  const partes = String(armazenado).split('$');
  if (partes.length !== 6 || partes[0] !== 'scrypt') return false;
  const [, N, r, p, sal, chave] = partes;
  const esperado = Buffer.from(chave, 'base64');
  const obtido = crypto.scryptSync(String(senha).normalize('NFKC'), Buffer.from(sal, 'base64'), esperado.length,
    { N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem });
  return crypto.timingSafeEqual(esperado, obtido);
}

// Hash fixo para gastar o mesmo tempo quando o e-mail não existe (evita descobrir contas pelo tempo de resposta).
const HASH_FALSO = hashSenha('senha-inexistente-para-tempo-constante');

/** Política de senha alinhada ao NIST SP 800-63B: comprimento manda mais que regras de composição. */
function validarSenha(senha, email = '') {
  if (typeof senha !== 'string' || senha.length < 12) return 'A senha precisa ter pelo menos 12 caracteres.';
  if (senha.length > 128) return 'A senha pode ter no máximo 128 caracteres.';
  const local = String(email).split('@')[0].toLowerCase();
  if (local.length >= 4 && senha.toLowerCase().includes(local)) return 'A senha não pode conter o seu e-mail.';
  if (/^(.)\1+$/.test(senha)) return 'A senha não pode repetir um único caractere.';
  const comuns = ['123456789012', 'senha1234567', 'password1234', 'escritorio123', 'contabilidade'];
  if (comuns.some((c) => senha.toLowerCase().includes(c))) return 'Essa senha é muito comum.';
  return null;
}

function tokenAleatorio(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function resumo(texto) {
  return crypto.createHash('sha256').update(texto).digest('hex');
}

/** Dez códigos no formato XXXXX-XXXXX, sem letras ambíguas. Só o hash é gravado. */
function gerarCodigosRecuperacao(quantidade = 10) {
  const alfabeto = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  return Array.from({ length: quantidade }, () => {
    const letras = Array.from({ length: 10 }, () => alfabeto[crypto.randomInt(alfabeto.length)]).join('');
    return `${letras.slice(0, 5)}-${letras.slice(5)}`;
  });
}

function normalizarCodigoRecuperacao(codigo) {
  return String(codigo).toUpperCase().replace(/[^A-Z0-9]/g, '');
}

module.exports = {
  hashSenha, conferirSenha, HASH_FALSO, validarSenha, tokenAleatorio, resumo,
  gerarCodigosRecuperacao, normalizarCodigoRecuperacao,
};
