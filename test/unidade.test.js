const test = require('node:test');
const assert = require('node:assert/strict');
const totp = require('../src/totp');
const seg = require('../src/seguranca');
const pol = require('../src/politica');

test('HOTP confere com os vetores da RFC 4226 (apêndice D)', () => {
  const chave = Buffer.from('12345678901234567890');
  const esperados = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  esperados.forEach((codigo, contador) => assert.equal(totp.hotp(chave, contador), codigo));
});

test('TOTP confere com os vetores SHA-1 da RFC 6238 (apêndice B)', () => {
  const chaveBruta = Buffer.from('12345678901234567890');
  const vetores = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']];
  for (const [segundos, codigo] of vetores) {
    assert.equal(totp.gerarTotp(null, segundos * 1000, { chaveBruta, digitos: 8 }), codigo);
  }
});

test('Base32 ida e volta preserva os bytes', () => {
  const original = Buffer.from('12345678901234567890');
  assert.equal(totp.paraBase32(original), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.deepEqual(totp.deBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'), original);
});

test('verificarTotp aceita um passo de tolerância e recusa reutilização', () => {
  const segredo = totp.gerarSegredo();
  const agora = 1_700_000_000_000;
  const codigo = totp.gerarTotp(segredo, agora);
  const passo = totp.verificarTotp(segredo, codigo, { instanteMs: agora + 30_000 });
  assert.equal(passo, totp.passoDoInstante(agora));
  assert.equal(totp.verificarTotp(segredo, codigo, { instanteMs: agora + 90_000 }), null, 'fora da janela');
  assert.equal(totp.verificarTotp(segredo, codigo, { instanteMs: agora, ultimoPassoUsado: passo }), null, 'replay');
  assert.equal(totp.verificarTotp(segredo, '12a456', { instanteMs: agora }), null, 'formato inválido');
});

test('hash de senha confere só com a senha certa', () => {
  const hash = seg.hashSenha('frase longa de teste 2026');
  assert.ok(seg.conferirSenha('frase longa de teste 2026', hash));
  assert.ok(!seg.conferirSenha('frase longa de teste 2027', hash));
  assert.ok(!seg.conferirSenha('qualquer', 'formato-invalido'));
});

test('política de senha recusa curtas, comuns e com o e-mail', () => {
  assert.ok(seg.validarSenha('curta'));
  assert.ok(seg.validarSenha('aaaaaaaaaaaaaaa'));
  assert.ok(seg.validarSenha('meu-joaosilva-2026', 'joaosilva@x.com'));
  assert.ok(seg.validarSenha('minhacontabilidade!'));
  assert.equal(seg.validarSenha('cavalo correto bateria grampo'), null);
});

test('códigos de recuperação têm formato e são únicos', () => {
  const codigos = seg.gerarCodigosRecuperacao();
  assert.equal(codigos.length, 10);
  assert.equal(new Set(codigos).size, 10);
  codigos.forEach((c) => assert.match(c, /^[A-Z2-9]{5}-[A-Z2-9]{5}$/));
  assert.equal(seg.normalizarCodigoRecuperacao(' abcde-fghij '), 'ABCDEFGHIJ');
});

test('matriz reproduz o resultado do artigo', () => {
  const total = Object.fromEntries(pol.MATRIZ.map((l) => [l.metodo, l.total]));
  assert.deepEqual(total, { 'Código por e-mail': 9, 'Código por SMS': 7, 'Aplicativo TOTP': 9, 'FIDO2/WebAuthn': 7 });
  const fido = pol.MATRIZ.find((l) => l.metodo.startsWith('FIDO2'));
  assert.equal(fido.notas.phishing, 3, 'FIDO2 é o único com nota máxima em phishing');
  assert.equal(pol.MATRIZ.filter((l) => l.notas.phishing === 3).length, 1);
});

test('avaliarAcesso aplica perfil e nível', () => {
  assert.deepEqual(pol.avaliarAcesso('auxiliar', 'totp', 'documentos-fiscais'), { permitido: true });
  assert.equal(pol.avaliarAcesso('auxiliar', 'fido2', 'folha').motivo, 'perfil');
  assert.equal(pol.avaliarAcesso('analista_folha', 'nenhum', 'folha').motivo, 'nivel');
  assert.equal(pol.avaliarAcesso('socio', 'totp', 'financeiro').exige, 'fido2');
  assert.equal(pol.avaliarAcesso('socio', 'recuperacao', 'documentos-fiscais').motivo, 'nivel');
  assert.deepEqual(pol.avaliarAcesso('socio', 'fido2', 'financeiro'), { permitido: true });
  assert.equal(pol.avaliarAcesso('socio', 'fido2', 'nao-existe').motivo, 'inexistente');
});
