// Aplicação HTTP: login, segundo fator (TOTP, FIDO2, recuperação), sessões, recursos por perfil e auditoria.
const express = require('express');
const path = require('node:path');
const QRCode = require('qrcode');
const webauthn = require('@simplewebauthn/server');

const { emTransacao } = require('./banco');
const totp = require('./totp');
const seg = require('./seguranca');
const pol = require('./politica');

const MINUTO = 60 * 1000;
const PRAZOS = {
  preMfa: 5 * MINUTO,          // entre a senha e o segundo fator
  inatividade: 15 * MINUTO,    // bloqueio por inatividade
  absoluto: 8 * 60 * MINUTO,   // uma jornada de trabalho
  bloqueioConta: 15 * MINUTO,
};
const FALHAS_PARA_BLOQUEIO = 5;
const EMISSOR = 'Cofre MFA Contábil';

function criarApp({ db, rpID = 'localhost', origem = 'http://localhost:3000', relogio = () => Date.now(), limitePorMinuto = 10 } = {}) {
  const app = express();
  const https = origem.startsWith('https://');
  app.disable('x-powered-by');
  app.set('trust proxy', false);

  // ---------- utilidades ----------
  const q = (sql) => db.prepare(sql);

  function auditar(req, evento, { usuario = null, email = null, detalhe = null, gravidade = 'info' } = {}) {
    q(`INSERT INTO auditoria (instante, usuario_id, email, evento, detalhe, ip, gravidade) VALUES (?,?,?,?,?,?,?)`)
      .run(relogio(), usuario?.id ?? null, usuario?.email ?? email, evento, detalhe, req.ip ?? null, gravidade);
  }

  function lerCookies(req) {
    const saida = {};
    for (const parte of (req.headers.cookie || '').split(';')) {
      const i = parte.indexOf('=');
      if (i > 0) saida[parte.slice(0, i).trim()] = decodeURIComponent(parte.slice(i + 1).trim());
    }
    return saida;
  }

  function gravarCookie(res, nome, valor, maxAgeMs) {
    const partes = [`${nome}=${encodeURIComponent(valor)}`, 'Path=/', 'HttpOnly', 'SameSite=Strict'];
    if (https) partes.push('Secure');
    partes.push(maxAgeMs > 0 ? `Max-Age=${Math.floor(maxAgeMs / 1000)}` : 'Max-Age=0');
    const atuais = res.getHeader('Set-Cookie') || [];
    res.setHeader('Set-Cookie', [...[].concat(atuais), partes.join('; ')]);
  }

  function erro(res, status, mensagem, extra = {}) {
    return res.status(status).json({ erro: mensagem, ...extra });
  }

  function fatores(usuarioId) {
    const u = q('SELECT totp_segredo FROM usuario WHERE id = ?').get(usuarioId);
    const chaves = q('SELECT id, apelido, criada_em, usada_em FROM credencial_fido2 WHERE usuario_id = ? ORDER BY criada_em').all(usuarioId);
    const codigos = q('SELECT COUNT(*) AS n FROM codigo_recuperacao WHERE usuario_id = ? AND usado_em IS NULL').get(usuarioId).n;
    return { totp: Boolean(u?.totp_segredo), fido2: chaves, codigosRestantes: codigos };
  }

  function temAlgumFator(usuarioId) {
    const f = fatores(usuarioId);
    return f.totp || f.fido2.length > 0;
  }

  // ---------- limite de tentativas por IP (janela deslizante simples) ----------
  const tentativas = new Map();
  function limitarPorIp(req, res, next) {
    const agora = relogio();
    const chave = `${req.ip}|${req.path}`;
    const lista = (tentativas.get(chave) || []).filter((t) => agora - t < MINUTO);
    if (lista.length >= limitePorMinuto) {
      const espera = Math.ceil((MINUTO - (agora - lista[0])) / 1000);
      res.setHeader('Retry-After', String(espera));
      auditar(req, 'limite_ip_excedido', { detalhe: req.path, gravidade: 'alerta' });
      return erro(res, 429, `Muitas tentativas. Aguarde ${espera} s.`, { esperaSegundos: espera });
    }
    lista.push(agora);
    tentativas.set(chave, lista);
    next();
  }

  // ---------- sessões ----------
  function criarSessao(res, usuario, nivel, metodo) {
    const token = seg.tokenAleatorio();
    const agora = relogio();
    const prazo = nivel === 'nenhum' ? PRAZOS.preMfa : PRAZOS.absoluto;
    q(`INSERT INTO sessao (id_hash, usuario_id, nivel, metodo, csrf, criada_em, ultimo_uso, expira_em) VALUES (?,?,?,?,?,?,?,?)`)
      .run(seg.resumo(token), usuario.id, nivel, metodo, seg.tokenAleatorio(18), agora, agora, agora + prazo);
    gravarCookie(res, 'sid', token, prazo);
  }

  function elevarSessao(req, res, nivel, metodo) {
    const s = req.sessao;
    // Rotaciona o identificador ao subir o nível (evita fixação de sessão).
    const token = seg.tokenAleatorio();
    const agora = relogio();
    const novoNivel = pol.nivelDe(nivel) > pol.nivelDe(s.nivel) ? nivel : s.nivel;
    const expira = Math.min(s.criada_em + PRAZOS.absoluto, agora + PRAZOS.absoluto);
    q(`UPDATE sessao SET id_hash = ?, nivel = ?, metodo = ?, desafio = NULL, ultimo_uso = ?, expira_em = ? WHERE id_hash = ?`)
      .run(seg.resumo(token), novoNivel, metodo, agora, expira, s.id_hash);
    gravarCookie(res, 'sid', token, expira - agora);
    s.nivel = novoNivel;
  }

  function carregarSessao(req, res, next) {
    const token = lerCookies(req).sid;
    if (!token) return next();
    const s = q(`SELECT s.*, u.email, u.nome, u.perfil, u.ativo FROM sessao s JOIN usuario u ON u.id = s.usuario_id WHERE s.id_hash = ?`)
      .get(seg.resumo(token));
    const agora = relogio();
    if (!s) return next();
    const inativa = s.nivel !== 'nenhum' && agora - s.ultimo_uso > PRAZOS.inatividade;
    if (agora > s.expira_em || inativa || !s.ativo) {
      q('DELETE FROM sessao WHERE id_hash = ?').run(s.id_hash);
      gravarCookie(res, 'sid', '', 0);
      if (inativa) auditar(req, 'sessao_expirada_inatividade', { usuario: { id: s.usuario_id, email: s.email } });
      return next();
    }
    q('UPDATE sessao SET ultimo_uso = ? WHERE id_hash = ?').run(agora, s.id_hash);
    req.sessao = s;
    req.usuario = { id: s.usuario_id, email: s.email, nome: s.nome, perfil: s.perfil };
    next();
  }

  // Requisições que alteram estado exigem o token CSRF da sessão no cabeçalho, além do cookie SameSite=Strict.
  function exigirCsrf(req, res, next) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || !req.sessao) return next();
    if (req.get('X-CSRF') !== req.sessao.csrf) return erro(res, 403, 'Requisição sem token CSRF válido.');
    next();
  }

  const exigirSessao = (nivelMinimo) => (req, res, next) => {
    if (!req.sessao) return erro(res, 401, 'Sessão inexistente ou expirada.');
    if (pol.nivelDe(req.sessao.nivel) < pol.nivelDe(nivelMinimo)) {
      return erro(res, 403, 'Esta ação exige um segundo fator mais forte.', { exige: nivelMinimo });
    }
    next();
  };

  // Cadastro de fator: no primeiro acesso (sem fator algum) basta a senha; depois disso, exige um fator já validado.
  function podeCadastrarFator(req, res, next) {
    if (!req.sessao) return erro(res, 401, 'Sessão inexistente ou expirada.');
    if (req.sessao.nivel === 'nenhum' && temAlgumFator(req.usuario.id)) {
      return erro(res, 403, 'Confirme o segundo fator antes de cadastrar outro.');
    }
    next();
  }

  // ---------- middlewares globais ----------
  app.use((req, res, next) => {
    res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (https) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use(express.json({ limit: '20kb' }));
  app.use(carregarSessao);
  app.use(exigirCsrf);

  // ---------- política (pública: é o conteúdo do artigo) ----------
  app.get('/api/politica', (req, res) => {
    res.json({ criterios: pol.CRITERIOS, matriz: pol.MATRIZ, perfis: pol.PERFIS,
      recursos: Object.fromEntries(Object.entries(pol.RECURSOS).map(([id, r]) => [id, { nome: r.nome, perfis: r.perfis, nivelMinimo: r.nivelMinimo }])) });
  });

  // ---------- login ----------
  app.post('/api/login', limitarPorIp, (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const senha = String(req.body?.senha || '');
    const usuario = q('SELECT * FROM usuario WHERE email = ?').get(email);
    const agora = relogio();

    if (!usuario) {
      seg.conferirSenha(senha, seg.HASH_FALSO);
      auditar(req, 'login_falhou', { email, detalhe: 'e-mail desconhecido', gravidade: 'aviso' });
      return erro(res, 401, 'E-mail ou senha incorretos.');
    }
    if (!usuario.ativo) {
      auditar(req, 'login_conta_inativa', { usuario, gravidade: 'aviso' });
      return erro(res, 401, 'E-mail ou senha incorretos.');
    }
    if (usuario.bloqueado_ate && usuario.bloqueado_ate > agora) {
      const minutos = Math.ceil((usuario.bloqueado_ate - agora) / MINUTO);
      auditar(req, 'login_conta_bloqueada', { usuario, gravidade: 'aviso' });
      return erro(res, 423, `Conta bloqueada por excesso de tentativas. Tente em ${minutos} min.`);
    }
    if (!seg.conferirSenha(senha, usuario.hash_senha)) {
      registrarFalha(req, usuario, 'senha');
      return erro(res, 401, 'E-mail ou senha incorretos.');
    }

    q('UPDATE usuario SET falhas_seguidas = 0, bloqueado_ate = NULL WHERE id = ?').run(usuario.id);
    q('DELETE FROM sessao WHERE usuario_id = ? AND nivel = ?').run(usuario.id, 'nenhum');

    // Autenticação adaptativa: dispositivo já confirmado dispensa o segundo fator dentro do prazo do perfil.
    const perfil = pol.PERFIS[usuario.perfil];
    const tokenDispositivo = lerCookies(req).disp;
    if (perfil.diasDispositivoConfiavel > 0 && tokenDispositivo && temAlgumFator(usuario.id)) {
      const disp = q('SELECT * FROM dispositivo_confiavel WHERE token_hash = ? AND usuario_id = ? AND expira_em > ?')
        .get(seg.resumo(tokenDispositivo), usuario.id, agora);
      if (disp) {
        criarSessao(res, usuario, 'totp', 'dispositivo-confiavel');
        auditar(req, 'login_ok', { usuario, detalhe: 'dispositivo confiável (adaptativo)' });
        return res.json({ etapa: 'ok' });
      }
    }

    criarSessao(res, usuario, 'nenhum', 'senha');
    auditar(req, 'senha_ok', { usuario });
    const f = fatores(usuario.id);
    if (!f.totp && f.fido2.length === 0) return res.json({ etapa: 'cadastro', metodoPrincipal: perfil.metodoPrincipal });
    res.json({ etapa: 'mfa', metodos: { totp: f.totp, fido2: f.fido2.length > 0, recuperacao: f.codigosRestantes > 0 }, metodoPrincipal: perfil.metodoPrincipal });
  });

  function registrarFalha(req, usuario, fator) {
    const falhas = usuario.falhas_seguidas + 1;
    const bloquear = falhas >= FALHAS_PARA_BLOQUEIO;
    q('UPDATE usuario SET falhas_seguidas = ?, bloqueado_ate = ? WHERE id = ?')
      .run(bloquear ? 0 : falhas, bloquear ? relogio() + PRAZOS.bloqueioConta : null, usuario.id);
    if (bloquear) {
      q('DELETE FROM sessao WHERE usuario_id = ? AND nivel = ?').run(usuario.id, 'nenhum');
      auditar(req, 'conta_bloqueada', { usuario, detalhe: `${FALHAS_PARA_BLOQUEIO} falhas seguidas (${fator})`, gravidade: 'alerta' });
    } else {
      auditar(req, `${fator}_incorreto`, { usuario, detalhe: `falha ${falhas} de ${FALHAS_PARA_BLOQUEIO}`, gravidade: 'aviso' });
    }
    return bloquear;
  }

  function lembrarDispositivo(req, res) {
    const perfil = pol.PERFIS[req.usuario.perfil];
    if (!req.body?.lembrar || perfil.diasDispositivoConfiavel <= 0) return;
    const token = seg.tokenAleatorio();
    const prazo = perfil.diasDispositivoConfiavel * 24 * 60 * MINUTO;
    q('INSERT INTO dispositivo_confiavel (token_hash, usuario_id, descricao, expira_em) VALUES (?,?,?,?)')
      .run(seg.resumo(token), req.usuario.id, String(req.get('User-Agent') || '').slice(0, 120), relogio() + prazo);
    gravarCookie(res, 'disp', token, prazo);
    auditar(req, 'dispositivo_confiavel_registrado', { usuario: req.usuario, detalhe: `${perfil.diasDispositivoConfiavel} dia(s)` });
  }

  // ---------- TOTP ----------
  app.post('/api/mfa/totp/verificar', limitarPorIp, exigirSessao('nenhum'), (req, res) => {
    const usuario = q('SELECT * FROM usuario WHERE id = ?').get(req.usuario.id);
    if (!usuario.totp_segredo) return erro(res, 400, 'Aplicativo autenticador não cadastrado.');
    const passo = totp.verificarTotp(usuario.totp_segredo, String(req.body?.codigo || '').trim(),
      { instanteMs: relogio(), ultimoPassoUsado: usuario.totp_ultimo_passo });
    if (passo === null) {
      const bloqueou = registrarFalha(req, usuario, 'totp');
      return erro(res, bloqueou ? 423 : 401, bloqueou ? 'Conta bloqueada por excesso de tentativas.' : 'Código incorreto ou já utilizado.');
    }
    q('UPDATE usuario SET totp_ultimo_passo = ?, falhas_seguidas = 0 WHERE id = ?').run(passo, usuario.id);
    const eraLogin = req.sessao.nivel === 'nenhum';
    elevarSessao(req, res, 'totp', 'totp');
    lembrarDispositivo(req, res);
    auditar(req, eraLogin ? 'login_ok' : 'step_up_ok', { usuario, detalhe: 'TOTP' });
    res.json({ ok: true, nivel: req.sessao.nivel });
  });

  app.post('/api/mfa/totp/iniciar', podeCadastrarFator, async (req, res) => {
    const segredo = totp.gerarSegredo();
    q('UPDATE usuario SET totp_pendente = ? WHERE id = ?').run(segredo, req.usuario.id);
    const uri = totp.uriOtpauth({ segredo, conta: req.usuario.email, emissor: EMISSOR });
    res.json({ segredo, uri, qr: await QRCode.toDataURL(uri, { margin: 1, width: 220 }) });
  });

  app.post('/api/mfa/totp/confirmar', limitarPorIp, podeCadastrarFator, (req, res) => {
    const usuario = q('SELECT * FROM usuario WHERE id = ?').get(req.usuario.id);
    if (!usuario.totp_pendente) return erro(res, 400, 'Inicie o cadastro do aplicativo primeiro.');
    const passo = totp.verificarTotp(usuario.totp_pendente, String(req.body?.codigo || '').trim(), { instanteMs: relogio() });
    if (passo === null) return erro(res, 401, 'Código não confere. Verifique o horário do celular e tente de novo.');
    const codigos = emTransacao(db, () => {
      q('UPDATE usuario SET totp_segredo = totp_pendente, totp_pendente = NULL, totp_ultimo_passo = ? WHERE id = ?').run(passo, usuario.id);
      return garantirCodigosRecuperacao(usuario.id);
    });
    elevarSessao(req, res, 'totp', 'totp');
    auditar(req, 'totp_cadastrado', { usuario });
    res.json({ ok: true, codigosRecuperacao: codigos });
  });

  /** Gera códigos de recuperação só se a pessoa ainda não tiver nenhum válido. */
  function garantirCodigosRecuperacao(usuarioId, forcar = false) {
    const restantes = q('SELECT COUNT(*) AS n FROM codigo_recuperacao WHERE usuario_id = ? AND usado_em IS NULL').get(usuarioId).n;
    if (restantes > 0 && !forcar) return null;
    q('DELETE FROM codigo_recuperacao WHERE usuario_id = ?').run(usuarioId);
    const codigos = seg.gerarCodigosRecuperacao();
    const inserir = q('INSERT INTO codigo_recuperacao (usuario_id, hash) VALUES (?, ?)');
    for (const c of codigos) inserir.run(usuarioId, seg.resumo(seg.normalizarCodigoRecuperacao(c)));
    return codigos;
  }

  // ---------- códigos de recuperação ----------
  app.post('/api/mfa/recuperacao', limitarPorIp, exigirSessao('nenhum'), (req, res) => {
    const usuario = q('SELECT * FROM usuario WHERE id = ?').get(req.usuario.id);
    const hash = seg.resumo(seg.normalizarCodigoRecuperacao(req.body?.codigo || ''));
    const codigo = q('SELECT id FROM codigo_recuperacao WHERE usuario_id = ? AND hash = ? AND usado_em IS NULL').get(usuario.id, hash);
    if (!codigo) {
      const bloqueou = registrarFalha(req, usuario, 'recuperacao');
      return erro(res, bloqueou ? 423 : 401, bloqueou ? 'Conta bloqueada por excesso de tentativas.' : 'Código de recuperação inválido ou já usado.');
    }
    q('UPDATE codigo_recuperacao SET usado_em = ? WHERE id = ?').run(relogio(), codigo.id);
    q('UPDATE usuario SET falhas_seguidas = 0 WHERE id = ?').run(usuario.id);
    elevarSessao(req, res, 'recuperacao', 'recuperacao');
    auditar(req, 'login_por_recuperacao', { usuario, detalhe: 'acesso limitado ao recadastro de fatores', gravidade: 'alerta' });
    res.json({ ok: true, nivel: 'recuperacao' });
  });

  app.post('/api/conta/codigos-recuperacao', exigirSessao('totp'), (req, res) => {
    const codigos = garantirCodigosRecuperacao(req.usuario.id, true);
    auditar(req, 'codigos_recuperacao_regerados', { usuario: req.usuario });
    res.json({ codigosRecuperacao: codigos });
  });

  // ---------- FIDO2 / WebAuthn ----------
  app.post('/api/fido2/registro/opcoes', podeCadastrarFator, async (req, res) => {
    let usuario = q('SELECT * FROM usuario WHERE id = ?').get(req.usuario.id);
    if (!usuario.webauthn_id_usuario) {
      q('UPDATE usuario SET webauthn_id_usuario = ? WHERE id = ?').run(seg.tokenAleatorio(32), usuario.id);
      usuario = q('SELECT * FROM usuario WHERE id = ?').get(usuario.id);
    }
    const existentes = q('SELECT id, transportes FROM credencial_fido2 WHERE usuario_id = ?').all(usuario.id);
    const opcoes = await webauthn.generateRegistrationOptions({
      rpName: EMISSOR, rpID, userName: usuario.email, userDisplayName: usuario.nome,
      userID: Buffer.from(usuario.webauthn_id_usuario, 'base64url'),
      attestationType: 'none',
      excludeCredentials: existentes.map((c) => ({ id: c.id, transports: c.transportes ? JSON.parse(c.transportes) : undefined })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    });
    q('UPDATE sessao SET desafio = ? WHERE id_hash = ?').run(opcoes.challenge, req.sessao.id_hash);
    res.json(opcoes);
  });

  app.post('/api/fido2/registro/verificar', podeCadastrarFator, async (req, res) => {
    if (!req.sessao.desafio) return erro(res, 400, 'Desafio ausente. Recomece o cadastro.');
    let resultado;
    try {
      resultado = await webauthn.verifyRegistrationResponse({
        response: req.body?.resposta, expectedChallenge: req.sessao.desafio, expectedOrigin: origem, expectedRPID: rpID,
      });
    } catch (e) {
      auditar(req, 'fido2_cadastro_falhou', { usuario: req.usuario, detalhe: e.message, gravidade: 'aviso' });
      return erro(res, 400, 'Não foi possível validar a chave de segurança.');
    } finally {
      q('UPDATE sessao SET desafio = NULL WHERE id_hash = ?').run(req.sessao.id_hash);
    }
    if (!resultado.verified) return erro(res, 400, 'Chave de segurança não verificada.');
    const { credential } = resultado.registrationInfo;
    const apelido = String(req.body?.apelido || 'Chave de segurança').slice(0, 40);
    const codigos = emTransacao(db, () => {
      q(`INSERT INTO credencial_fido2 (id, usuario_id, chave_publica, contador, transportes, apelido, criada_em) VALUES (?,?,?,?,?,?,?)`)
        .run(credential.id, req.usuario.id, Buffer.from(credential.publicKey), credential.counter,
          JSON.stringify(credential.transports || []), apelido, relogio());
      return garantirCodigosRecuperacao(req.usuario.id);
    });
    // Cadastrar a chave já prova a posse dela: a sessão sobe para FIDO2.
    elevarSessao(req, res, 'fido2', 'fido2');
    auditar(req, 'fido2_cadastrada', { usuario: req.usuario, detalhe: apelido });
    res.json({ ok: true, codigosRecuperacao: codigos });
  });

  app.post('/api/fido2/autenticacao/opcoes', exigirSessao('nenhum'), async (req, res) => {
    const chaves = q('SELECT id, transportes FROM credencial_fido2 WHERE usuario_id = ?').all(req.usuario.id);
    if (chaves.length === 0) return erro(res, 400, 'Nenhuma chave de segurança cadastrada.');
    const opcoes = await webauthn.generateAuthenticationOptions({
      rpID, userVerification: 'preferred',
      allowCredentials: chaves.map((c) => ({ id: c.id, transports: c.transportes ? JSON.parse(c.transportes) : undefined })),
    });
    q('UPDATE sessao SET desafio = ? WHERE id_hash = ?').run(opcoes.challenge, req.sessao.id_hash);
    res.json(opcoes);
  });

  app.post('/api/fido2/autenticacao/verificar', limitarPorIp, exigirSessao('nenhum'), async (req, res) => {
    const usuario = q('SELECT * FROM usuario WHERE id = ?').get(req.usuario.id);
    const resposta = req.body?.resposta;
    const chave = q('SELECT * FROM credencial_fido2 WHERE id = ? AND usuario_id = ?').get(String(resposta?.id || ''), usuario.id);
    const desafio = req.sessao.desafio;
    q('UPDATE sessao SET desafio = NULL WHERE id_hash = ?').run(req.sessao.id_hash);
    if (!chave || !desafio) {
      registrarFalha(req, usuario, 'fido2');
      return erro(res, 401, 'Chave de segurança não reconhecida.');
    }
    let resultado;
    try {
      resultado = await webauthn.verifyAuthenticationResponse({
        response: resposta, expectedChallenge: desafio, expectedOrigin: origem, expectedRPID: rpID,
        credential: { id: chave.id, publicKey: new Uint8Array(chave.chave_publica), counter: chave.contador,
          transports: chave.transportes ? JSON.parse(chave.transportes) : undefined },
      });
    } catch (e) {
      registrarFalha(req, usuario, 'fido2');
      auditar(req, 'fido2_rejeitada', { usuario, detalhe: e.message, gravidade: 'alerta' });
      return erro(res, 401, 'A chave de segurança não foi aceita.');
    }
    if (!resultado.verified) {
      registrarFalha(req, usuario, 'fido2');
      return erro(res, 401, 'A chave de segurança não foi aceita.');
    }
    q('UPDATE credencial_fido2 SET contador = ?, usada_em = ? WHERE id = ?').run(resultado.authenticationInfo.newCounter, relogio(), chave.id);
    q('UPDATE usuario SET falhas_seguidas = 0 WHERE id = ?').run(usuario.id);
    const eraLogin = req.sessao.nivel === 'nenhum';
    elevarSessao(req, res, 'fido2', 'fido2');
    lembrarDispositivo(req, res);
    auditar(req, eraLogin ? 'login_ok' : 'step_up_ok', { usuario, detalhe: `FIDO2 (${chave.apelido})` });
    res.json({ ok: true, nivel: 'fido2' });
  });

  app.delete('/api/fido2/:id', exigirSessao('totp'), (req, res) => {
    const f = fatores(req.usuario.id);
    const chave = f.fido2.find((c) => c.id === req.params.id);
    if (!chave) return erro(res, 404, 'Chave não encontrada.');
    if (!f.totp && f.fido2.length === 1) return erro(res, 409, 'Esta é a sua única forma de segundo fator. Cadastre outra antes de remover.');
    q('DELETE FROM credencial_fido2 WHERE id = ? AND usuario_id = ?').run(chave.id, req.usuario.id);
    auditar(req, 'fido2_removida', { usuario: req.usuario, detalhe: chave.apelido, gravidade: 'aviso' });
    res.json({ ok: true });
  });

  // ---------- sessão e conta ----------
  app.get('/api/sessao', exigirSessao('nenhum'), (req, res) => {
    const perfil = pol.PERFIS[req.usuario.perfil];
    const f = fatores(req.usuario.id);
    const recursos = Object.entries(pol.RECURSOS).filter(([, r]) => r.perfis.includes(req.usuario.perfil))
      .map(([id, r]) => ({ id, nome: r.nome, nivelMinimo: r.nivelMinimo, ...pol.avaliarAcesso(req.usuario.perfil, req.sessao.nivel, id) }));
    const pendencias = [];
    if (perfil.metodoPrincipal === 'fido2' && f.fido2.length === 0) pendencias.push('Cadastre uma chave FIDO2: ela é obrigatória para o seu perfil.');
    if (perfil.metodoPrincipal === 'fido2' && f.fido2.length === 1) pendencias.push('Cadastre uma segunda chave FIDO2 de reserva.');
    if (f.codigosRestantes > 0 && f.codigosRestantes <= 3) pendencias.push(`Restam só ${f.codigosRestantes} códigos de recuperação. Gere novos.`);
    res.json({
      usuario: req.usuario, nivel: req.sessao.nivel, metodo: req.sessao.metodo, csrf: req.sessao.csrf,
      expiraEm: req.sessao.expira_em, inatividadeMin: PRAZOS.inatividade / MINUTO,
      perfil: { id: req.usuario.perfil, ...perfil }, fatores: f, recursos, pendencias,
    });
  });

  app.post('/api/logout', (req, res) => {
    if (req.sessao) {
      q('DELETE FROM sessao WHERE id_hash = ?').run(req.sessao.id_hash);
      auditar(req, 'logout', { usuario: req.usuario });
    }
    gravarCookie(res, 'sid', '', 0);
    res.json({ ok: true });
  });

  app.delete('/api/conta/dispositivos-confiaveis', exigirSessao('totp'), (req, res) => {
    const { changes } = q('DELETE FROM dispositivo_confiavel WHERE usuario_id = ?').run(req.usuario.id);
    gravarCookie(res, 'disp', '', 0);
    auditar(req, 'dispositivos_confiaveis_revogados', { usuario: req.usuario, detalhe: `${changes} dispositivo(s)` });
    res.json({ ok: true, removidos: changes });
  });

  app.post('/api/conta/senha', exigirSessao('totp'), (req, res) => {
    const usuario = q('SELECT * FROM usuario WHERE id = ?').get(req.usuario.id);
    if (!seg.conferirSenha(String(req.body?.atual || ''), usuario.hash_senha)) return erro(res, 401, 'Senha atual incorreta.');
    const problema = seg.validarSenha(req.body?.nova, usuario.email);
    if (problema) return erro(res, 400, problema);
    q('UPDATE usuario SET hash_senha = ? WHERE id = ?').run(seg.hashSenha(req.body.nova), usuario.id);
    q('DELETE FROM sessao WHERE usuario_id = ? AND id_hash <> ?').run(usuario.id, req.sessao.id_hash);
    auditar(req, 'senha_alterada', { usuario, detalhe: 'outras sessões encerradas' });
    res.json({ ok: true });
  });

  // ---------- recursos protegidos ----------
  app.get('/api/recursos/:id', exigirSessao('nenhum'), (req, res) => {
    const decisao = pol.avaliarAcesso(req.usuario.perfil, req.sessao.nivel, req.params.id);
    if (!decisao.permitido) {
      auditar(req, 'acesso_negado', { usuario: req.usuario, detalhe: `${req.params.id} (${decisao.motivo})`, gravidade: decisao.motivo === 'perfil' ? 'alerta' : 'aviso' });
      if (decisao.motivo === 'nivel') return erro(res, 403, 'Este recurso exige um segundo fator mais forte.', { exige: decisao.exige });
      return erro(res, decisao.motivo === 'inexistente' ? 404 : 403, 'Seu perfil não tem acesso a este recurso.');
    }
    const recurso = pol.RECURSOS[req.params.id];
    auditar(req, 'recurso_acessado', { usuario: req.usuario, detalhe: req.params.id });
    res.json({ id: req.params.id, nome: recurso.nome, conteudo: recurso.conteudo });
  });

  // ---------- administração (sócio com FIDO2) ----------
  const exigirAdmin = (req, res, next) => {
    if (!req.sessao) return erro(res, 401, 'Sessão inexistente ou expirada.');
    const decisao = pol.avaliarAcesso(req.usuario.perfil, req.sessao.nivel, 'administracao');
    if (!decisao.permitido) {
      auditar(req, 'acesso_negado', { usuario: req.usuario, detalhe: `administracao (${decisao.motivo})`, gravidade: 'alerta' });
      return erro(res, 403, decisao.motivo === 'nivel' ? 'A administração exige chave FIDO2.' : 'Acesso restrito aos sócios.', { exige: decisao.exige });
    }
    next();
  };

  app.get('/api/admin/usuarios', exigirAdmin, (req, res) => {
    const usuarios = q('SELECT id, email, nome, perfil, ativo, bloqueado_ate, totp_segredo IS NOT NULL AS totp FROM usuario ORDER BY nome').all()
      .map((u) => ({ ...u, totp: Boolean(u.totp), ativo: Boolean(u.ativo), bloqueado: Boolean(u.bloqueado_ate && u.bloqueado_ate > relogio()),
        chavesFido2: q('SELECT COUNT(*) AS n FROM credencial_fido2 WHERE usuario_id = ?').get(u.id).n }));
    res.json(usuarios);
  });

  app.post('/api/admin/usuarios', exigirAdmin, (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const nome = String(req.body?.nome || '').trim();
    const perfil = String(req.body?.perfil || '');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return erro(res, 400, 'E-mail inválido.');
    if (nome.length < 3) return erro(res, 400, 'Informe o nome completo.');
    if (!pol.PERFIS[perfil]) return erro(res, 400, 'Perfil inválido.');
    const problema = seg.validarSenha(req.body?.senha, email);
    if (problema) return erro(res, 400, problema);
    try {
      const { lastInsertRowid } = q('INSERT INTO usuario (email, nome, perfil, hash_senha, criado_em) VALUES (?,?,?,?,?)')
        .run(email, nome, perfil, seg.hashSenha(req.body.senha), relogio());
      auditar(req, 'usuario_criado', { usuario: req.usuario, detalhe: `${email} (${perfil})` });
      res.status(201).json({ id: Number(lastInsertRowid) });
    } catch {
      erro(res, 409, 'Já existe uma conta com esse e-mail.');
    }
  });

  app.post('/api/admin/usuarios/:id/:acao', exigirAdmin, (req, res) => {
    const alvo = q('SELECT * FROM usuario WHERE id = ?').get(Number(req.params.id));
    if (!alvo) return erro(res, 404, 'Usuário não encontrado.');
    const acao = req.params.acao;
    if (alvo.id === req.usuario.id && acao !== 'desbloquear') return erro(res, 409, 'Peça a outro sócio para alterar a sua própria conta.');
    if (acao === 'desbloquear') {
      q('UPDATE usuario SET falhas_seguidas = 0, bloqueado_ate = NULL WHERE id = ?').run(alvo.id);
    } else if (acao === 'resetar-mfa') {
      emTransacao(db, () => {
        q('UPDATE usuario SET totp_segredo = NULL, totp_pendente = NULL, totp_ultimo_passo = -1 WHERE id = ?').run(alvo.id);
        q('DELETE FROM credencial_fido2 WHERE usuario_id = ?').run(alvo.id);
        q('DELETE FROM codigo_recuperacao WHERE usuario_id = ?').run(alvo.id);
        q('DELETE FROM dispositivo_confiavel WHERE usuario_id = ?').run(alvo.id);
        q('DELETE FROM sessao WHERE usuario_id = ?').run(alvo.id);
      });
    } else if (acao === 'desativar' || acao === 'reativar') {
      q('UPDATE usuario SET ativo = ? WHERE id = ?').run(acao === 'reativar' ? 1 : 0, alvo.id);
      if (acao === 'desativar') q('DELETE FROM sessao WHERE usuario_id = ?').run(alvo.id);
    } else {
      return erro(res, 400, 'Ação desconhecida.');
    }
    auditar(req, `admin_${acao.replace('-', '_')}`, { usuario: req.usuario, detalhe: alvo.email, gravidade: acao === 'resetar-mfa' ? 'alerta' : 'info' });
    res.json({ ok: true });
  });

  app.get('/api/admin/auditoria', exigirAdmin, (req, res) => {
    const limite = Math.min(Math.max(Number(req.query.limite) || 100, 1), 500);
    const gravidade = ['info', 'aviso', 'alerta'].includes(req.query.gravidade) ? req.query.gravidade : null;
    const linhas = gravidade
      ? q('SELECT * FROM auditoria WHERE gravidade = ? ORDER BY id DESC LIMIT ?').all(gravidade, limite)
      : q('SELECT * FROM auditoria ORDER BY id DESC LIMIT ?').all(limite);
    const resumo = q(`SELECT gravidade, COUNT(*) AS n FROM auditoria WHERE instante > ? GROUP BY gravidade`).all(relogio() - 24 * 60 * MINUTO);
    res.json({ eventos: linhas, resumo24h: Object.fromEntries(resumo.map((r) => [r.gravidade, r.n])) });
  });

  // ---------- portal ----------
  app.use('/vendor', express.static(path.join(__dirname, '..', 'node_modules', '@simplewebauthn', 'browser', 'esm'), { maxAge: '1d' }));
  app.use(express.static(path.join(__dirname, '..', 'public'), { index: 'index.html' }));
  app.use('/api', (req, res) => erro(res, 404, 'Rota inexistente.'));

  // Erro inesperado: registra no servidor e não expõe detalhes.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed' || err.type === 'entity.too.large') return erro(res, 400, 'Requisição inválida.');
    console.error(err);
    erro(res, 500, 'Erro interno.');
  });

  // Limpeza periódica de sessões e dispositivos vencidos.
  function limpar() {
    const agora = relogio();
    q('DELETE FROM sessao WHERE expira_em < ?').run(agora);
    q('DELETE FROM dispositivo_confiavel WHERE expira_em < ?').run(agora);
    for (const [chave, lista] of tentativas) if (lista.every((t) => agora - t >= MINUTO)) tentativas.delete(chave);
  }
  app.locals.limpar = limpar;

  return app;
}

module.exports = { criarApp, PRAZOS, FALHAS_PARA_BLOQUEIO };
