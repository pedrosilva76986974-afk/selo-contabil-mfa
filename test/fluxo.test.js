// Testes de ponta a ponta por HTTP, com banco em memória e relógio controlado.
const test = require('node:test');
const assert = require('node:assert/strict');
const { abrirBanco } = require('../src/banco');
const { criarApp } = require('../src/app');
const { hashSenha } = require('../src/seguranca');
const totp = require('../src/totp');

const SENHA = 'frase secreta de teste 2026';

async function ambiente({ limitePorMinuto = 1000 } = {}) {
  const db = abrirBanco(':memory:');
  let agora = 1_800_000_000_000;
  const relogio = { agora: () => agora, avancar: (ms) => { agora += ms; } };
  const app = criarApp({ db, relogio: relogio.agora, limitePorMinuto });
  const servidor = await new Promise((ok) => { const s = app.listen(0, () => ok(s)); });
  const base = `http://127.0.0.1:${servidor.address().port}`;
  const inserir = db.prepare('INSERT INTO usuario (email, nome, perfil, hash_senha, criado_em) VALUES (?,?,?,?,?)');
  for (const [email, nome, perfil] of [['aux@e.test', 'Ana', 'auxiliar'], ['folha@e.test', 'Bruno', 'analista_folha'], ['socio@e.test', 'Carla', 'socio']]) {
    inserir.run(email, nome, perfil, hashSenha(SENHA), agora);
  }
  return { db, relogio, base, fechar: () => new Promise((ok) => servidor.close(ok)) };
}

/** Cliente HTTP que guarda cookies e envia o token CSRF, como o navegador faria. */
function cliente(base) {
  const cookies = {};
  let csrf = null;
  async function req(metodo, rota, corpo, { semCsrf = false } = {}) {
    const headers = { 'Content-Type': 'application/json', Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ') };
    if (csrf && !semCsrf && metodo !== 'GET') headers['X-CSRF'] = csrf;
    const r = await fetch(base + rota, { method: metodo, headers, body: corpo === undefined ? undefined : JSON.stringify(corpo) });
    for (const linha of r.headers.getSetCookie()) {
      const [par, ...attrs] = linha.split(';');
      const [nome, valor] = par.split('=');
      if (attrs.some((a) => a.trim() === 'Max-Age=0')) delete cookies[nome.trim()];
      else cookies[nome.trim()] = valor;
    }
    const dados = await r.json().catch(() => ({}));
    return { status: r.status, dados, headers: r.headers };
  }
  return {
    cookies,
    req,
    async atualizarCsrf() {
      const r = await req('GET', '/api/sessao');
      csrf = r.dados.csrf ?? null;
      return r;
    },
  };
}

/** Faz login e cadastra o TOTP no primeiro acesso. Devolve o segredo e os códigos de recuperação. */
async function primeiroAcessoComTotp(c, email, relogio) {
  const login = await c.req('POST', '/api/login', { email, senha: SENHA });
  assert.equal(login.dados.etapa, 'cadastro');
  await c.atualizarCsrf();
  const inicio = await c.req('POST', '/api/mfa/totp/iniciar', {});
  assert.equal(inicio.status, 200);
  assert.match(inicio.dados.uri, /^otpauth:\/\/totp\//);
  assert.match(inicio.dados.qr, /^data:image\/png;base64,/);
  const conf = await c.req('POST', '/api/mfa/totp/confirmar', { codigo: totp.gerarTotp(inicio.dados.segredo, relogio.agora()) });
  assert.equal(conf.status, 200);
  await c.atualizarCsrf();
  return { segredo: inicio.dados.segredo, codigos: conf.dados.codigosRecuperacao };
}

test('primeiro acesso, cadastro de TOTP, login com segundo fator e logout', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    const { segredo, codigos } = await primeiroAcessoComTotp(c, 'aux@e.test', amb.relogio);
    assert.equal(codigos.length, 10);

    let s = await c.atualizarCsrf();
    assert.equal(s.dados.nivel, 'totp');
    assert.equal((await c.req('GET', '/api/recursos/documentos-fiscais')).status, 200);
    assert.equal((await c.req('GET', '/api/recursos/folha')).status, 403, 'auxiliar não vê a folha');

    assert.equal((await c.req('POST', '/api/logout', {})).status, 200);
    assert.equal((await c.req('GET', '/api/sessao')).status, 401);

    amb.relogio.avancar(31_000);
    const login = await c.req('POST', '/api/login', { email: 'aux@e.test', senha: SENHA });
    assert.equal(login.dados.etapa, 'mfa');
    assert.deepEqual(login.dados.metodos, { totp: true, fido2: false, recuperacao: true });
    await c.atualizarCsrf();
    assert.equal((await c.req('GET', '/api/recursos/documentos-fiscais')).status, 403, 'só a senha não abre nada');

    const codigo = totp.gerarTotp(segredo, amb.relogio.agora());
    assert.equal((await c.req('POST', '/api/mfa/totp/verificar', { codigo })).status, 200);
    s = await c.atualizarCsrf();
    assert.equal(s.dados.nivel, 'totp');

    // O mesmo código não pode ser usado de novo (replay), nem em outra sessão.
    const outro = cliente(amb.base);
    await outro.req('POST', '/api/login', { email: 'aux@e.test', senha: SENHA });
    await outro.atualizarCsrf();
    assert.equal((await outro.req('POST', '/api/mfa/totp/verificar', { codigo })).status, 401);
  } finally {
    await amb.fechar();
  }
});

test('sessão só com senha não cadastra novo fator quando já existe um', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    await primeiroAcessoComTotp(c, 'folha@e.test', amb.relogio);
    await c.req('POST', '/api/logout', {});
    const atacante = cliente(amb.base);
    await atacante.req('POST', '/api/login', { email: 'folha@e.test', senha: SENHA });
    await atacante.atualizarCsrf();
    assert.equal((await atacante.req('POST', '/api/mfa/totp/iniciar', {})).status, 403);
    assert.equal((await atacante.req('POST', '/api/fido2/registro/opcoes', {})).status, 403);
  } finally {
    await amb.fechar();
  }
});

test('quinta senha errada bloqueia a conta por 15 minutos', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    for (let i = 0; i < 4; i++) assert.equal((await c.req('POST', '/api/login', { email: 'aux@e.test', senha: 'errada' })).status, 401);
    assert.equal((await c.req('POST', '/api/login', { email: 'aux@e.test', senha: 'errada' })).status, 401);
    assert.equal((await c.req('POST', '/api/login', { email: 'aux@e.test', senha: SENHA })).status, 423, 'bloqueada mesmo com a senha certa');
    amb.relogio.avancar(15 * 60_000 + 1);
    assert.equal((await c.req('POST', '/api/login', { email: 'aux@e.test', senha: SENHA })).status, 200);
    const eventos = amb.db.prepare("SELECT COUNT(*) AS n FROM auditoria WHERE evento = 'conta_bloqueada'").get().n;
    assert.equal(eventos, 1);
  } finally {
    await amb.fechar();
  }
});

test('códigos TOTP errados também contam para o bloqueio', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    await primeiroAcessoComTotp(c, 'aux@e.test', amb.relogio);
    await c.req('POST', '/api/logout', {});
    await c.req('POST', '/api/login', { email: 'aux@e.test', senha: SENHA });
    await c.atualizarCsrf();
    for (let i = 0; i < 4; i++) assert.equal((await c.req('POST', '/api/mfa/totp/verificar', { codigo: '000000' })).status, 401);
    assert.equal((await c.req('POST', '/api/mfa/totp/verificar', { codigo: '000000' })).status, 423);
    assert.equal((await c.req('GET', '/api/sessao')).status, 401, 'a sessão pré-MFA foi encerrada');
  } finally {
    await amb.fechar();
  }
});

test('e-mail desconhecido e senha errada dão a mesma resposta', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    const a = await c.req('POST', '/api/login', { email: 'ninguem@e.test', senha: 'x' });
    const b = await c.req('POST', '/api/login', { email: 'aux@e.test', senha: 'x' });
    assert.equal(a.status, b.status);
    assert.deepEqual(a.dados, b.dados);
  } finally {
    await amb.fechar();
  }
});

test('sócio com TOTP não abre financeiro nem administração sem FIDO2', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    await primeiroAcessoComTotp(c, 'socio@e.test', amb.relogio);
    const s = await c.atualizarCsrf();
    assert.ok(s.dados.pendencias.some((p) => p.includes('FIDO2')));
    assert.equal((await c.req('GET', '/api/recursos/documentos-fiscais')).status, 200);
    const fin = await c.req('GET', '/api/recursos/financeiro');
    assert.equal(fin.status, 403);
    assert.equal(fin.dados.exige, 'fido2');
    assert.equal((await c.req('GET', '/api/admin/usuarios')).status, 403);

    // O desafio FIDO2 é emitido, mas uma resposta forjada é recusada.
    const op = await c.req('POST', '/api/fido2/registro/opcoes', {});
    assert.equal(op.status, 200);
    assert.ok(op.dados.challenge);
    assert.equal(op.dados.rp.id, 'localhost');
    const falsa = await c.req('POST', '/api/fido2/registro/verificar', { resposta: { id: 'x', rawId: 'x', type: 'public-key', response: {} } });
    assert.equal(falsa.status, 400);
  } finally {
    await amb.fechar();
  }
});

test('código de recuperação vale uma vez e só libera o recadastro', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    const { codigos } = await primeiroAcessoComTotp(c, 'folha@e.test', amb.relogio);
    await c.req('POST', '/api/logout', {});

    await c.req('POST', '/api/login', { email: 'folha@e.test', senha: SENHA });
    await c.atualizarCsrf();
    assert.equal((await c.req('POST', '/api/mfa/recuperacao', { codigo: codigos[0].toLowerCase() })).status, 200);
    const s = await c.atualizarCsrf();
    assert.equal(s.dados.nivel, 'recuperacao');
    assert.equal(s.dados.fatores.codigosRestantes, 9);
    assert.equal((await c.req('GET', '/api/recursos/folha')).status, 403, 'recuperação não abre sistemas');
    assert.equal((await c.req('POST', '/api/mfa/totp/iniciar', {})).status, 200, 'mas permite recadastrar o celular');
    await c.req('POST', '/api/logout', {});

    await c.req('POST', '/api/login', { email: 'folha@e.test', senha: SENHA });
    await c.atualizarCsrf();
    assert.equal((await c.req('POST', '/api/mfa/recuperacao', { codigo: codigos[0] })).status, 401, 'código já usado');
    const alerta = amb.db.prepare("SELECT gravidade FROM auditoria WHERE evento = 'login_por_recuperacao'").get();
    assert.equal(alerta.gravidade, 'alerta');
  } finally {
    await amb.fechar();
  }
});

test('dispositivo confiável dispensa o segundo fator do auxiliar, mas nunca do sócio', async () => {
  const amb = await ambiente();
  try {
    for (const [email, deveDispensar] of [['aux@e.test', true], ['socio@e.test', false]]) {
      const c = cliente(amb.base);
      const { segredo } = await primeiroAcessoComTotp(c, email, amb.relogio);
      await c.req('POST', '/api/logout', {});
      amb.relogio.avancar(31_000);
      await c.req('POST', '/api/login', { email, senha: SENHA });
      await c.atualizarCsrf();
      await c.req('POST', '/api/mfa/totp/verificar', { codigo: totp.gerarTotp(segredo, amb.relogio.agora()), lembrar: true });
      assert.equal(Boolean(c.cookies.disp), deveDispensar);
      await c.req('POST', '/api/logout', {});
      const login = await c.req('POST', '/api/login', { email, senha: SENHA });
      assert.equal(login.dados.etapa, deveDispensar ? 'ok' : 'mfa', email);
    }
    // Depois de 7 dias o auxiliar volta a confirmar o segundo fator.
    const c = cliente(amb.base);
    const linha = amb.db.prepare("SELECT d.expira_em FROM dispositivo_confiavel d JOIN usuario u ON u.id = d.usuario_id WHERE u.email = 'aux@e.test'").get();
    assert.ok(linha.expira_em - amb.relogio.agora() <= 7 * 24 * 3600_000);
  } finally {
    await amb.fechar();
  }
});

test('requisição sem token CSRF é recusada', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    await primeiroAcessoComTotp(c, 'aux@e.test', amb.relogio);
    assert.equal((await c.req('POST', '/api/conta/codigos-recuperacao', {}, { semCsrf: true })).status, 403);
    assert.equal((await c.req('POST', '/api/conta/codigos-recuperacao', {})).status, 200);
  } finally {
    await amb.fechar();
  }
});

test('sessão expira após 15 minutos sem uso', async () => {
  const amb = await ambiente();
  try {
    const c = cliente(amb.base);
    await primeiroAcessoComTotp(c, 'aux@e.test', amb.relogio);
    amb.relogio.avancar(14 * 60_000);
    assert.equal((await c.req('GET', '/api/sessao')).status, 200, 'uso renova o prazo');
    amb.relogio.avancar(16 * 60_000);
    assert.equal((await c.req('GET', '/api/sessao')).status, 401);
  } finally {
    await amb.fechar();
  }
});

test('limite por IP responde 429 com Retry-After', async () => {
  const amb = await ambiente({ limitePorMinuto: 3 });
  try {
    const c = cliente(amb.base);
    for (let i = 0; i < 3; i++) await c.req('POST', '/api/login', { email: 'x@e.test', senha: 'x' });
    const r = await c.req('POST', '/api/login', { email: 'x@e.test', senha: 'x' });
    assert.equal(r.status, 429);
    assert.ok(Number(r.headers.get('retry-after')) > 0);
    amb.relogio.avancar(61_000);
    assert.equal((await c.req('POST', '/api/login', { email: 'x@e.test', senha: 'x' })).status, 401);
  } finally {
    await amb.fechar();
  }
});

test('cabeçalhos de segurança e cookie de sessão protegido', async () => {
  const amb = await ambiente();
  try {
    const r = await fetch(`${amb.base}/api/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'aux@e.test', senha: SENHA }) });
    const cookie = r.headers.getSetCookie().find((l) => l.startsWith('sid='));
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Strict/);
    assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.equal(r.headers.get('x-powered-by'), null);
  } finally {
    await amb.fechar();
  }
});
