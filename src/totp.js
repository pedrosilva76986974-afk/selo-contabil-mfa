// TOTP (RFC 6238) sobre HOTP (RFC 4226), sem dependências externas.
const crypto = require('node:crypto');

const ALFABETO = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const INTERVALO = 30;
const DIGITOS = 6;

function paraBase32(buffer) {
  let bits = 0;
  let valor = 0;
  let saida = '';
  for (const byte of buffer) {
    valor = (valor << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      saida += ALFABETO[(valor >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) saida += ALFABETO[(valor << (5 - bits)) & 31];
  return saida;
}

function deBase32(texto) {
  const limpo = texto.toUpperCase().replace(/[\s=]/g, '');
  let bits = 0;
  let valor = 0;
  const bytes = [];
  for (const letra of limpo) {
    const indice = ALFABETO.indexOf(letra);
    if (indice < 0) throw new Error('Segredo Base32 inválido');
    valor = (valor << 5) | indice;
    bits += 5;
    if (bits >= 8) {
      bytes.push((valor >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** Gera um segredo de 160 bits, o tamanho recomendado pela RFC 4226 para HMAC-SHA1. */
function gerarSegredo() {
  return paraBase32(crypto.randomBytes(20));
}

function hotp(chave, contador, digitos = DIGITOS, algoritmo = 'sha1') {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(contador));
  const resumo = crypto.createHmac(algoritmo, chave).update(buffer).digest();
  const inicio = resumo[resumo.length - 1] & 0x0f;
  const numero = resumo.readUInt32BE(inicio) & 0x7fffffff;
  return String(numero % 10 ** digitos).padStart(digitos, '0');
}

function passoDoInstante(instanteMs) {
  return Math.floor(instanteMs / 1000 / INTERVALO);
}

function gerarTotp(segredoBase32, instanteMs = Date.now(), opcoes = {}) {
  const chave = opcoes.chaveBruta ?? deBase32(segredoBase32);
  return hotp(chave, passoDoInstante(instanteMs), opcoes.digitos, opcoes.algoritmo);
}

/**
 * Confere o código aceitando um passo de tolerância para cada lado (relógio do celular
 * adiantado ou atrasado). Devolve o passo aceito, para o chamador impedir a reutilização
 * do mesmo código (replay), ou null quando o código não confere.
 */
function verificarTotp(segredoBase32, codigo, { instanteMs = Date.now(), tolerancia = 1, ultimoPassoUsado = -1 } = {}) {
  if (typeof codigo !== 'string' || !/^\d{6}$/.test(codigo)) return null;
  const chave = deBase32(segredoBase32);
  const atual = passoDoInstante(instanteMs);
  for (let passo = atual - tolerancia; passo <= atual + tolerancia; passo++) {
    if (passo <= ultimoPassoUsado) continue;
    const esperado = Buffer.from(hotp(chave, passo));
    if (crypto.timingSafeEqual(esperado, Buffer.from(codigo))) return passo;
  }
  return null;
}

function uriOtpauth({ segredo, conta, emissor }) {
  const rotulo = encodeURIComponent(`${emissor}:${conta}`);
  const params = new URLSearchParams({ secret: segredo, issuer: emissor, algorithm: 'SHA1', digits: String(DIGITOS), period: String(INTERVALO) });
  return `otpauth://totp/${rotulo}?${params}`;
}

module.exports = { gerarSegredo, gerarTotp, verificarTotp, uriOtpauth, paraBase32, deBase32, hotp, passoDoInstante };
