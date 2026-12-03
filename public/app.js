import { startRegistration, startAuthentication, browserSupportsWebAuthn } from '/vendor/index.js';

const tela = document.getElementById('tela');
const nav = document.getElementById('nav');
let sessao = null;
let politica = null;
let ultimaEtapa = null;
let rotaAtual = 'painel';

const NOMES_NIVEL = { nenhum: 'Só senha', recuperacao: 'Recuperação', totp: 'TOTP', fido2: 'FIDO2' };
const NOMES_METODO = { totp: 'aplicativo autenticador (TOTP)', fido2: 'chave de segurança FIDO2' };

// ---------- utilidades ----------
function h(tag, atributos = {}, ...filhos) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(atributos || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const f of filhos.flat()) if (f != null && f !== false) el.append(f instanceof Node ? f : String(f));
  return el;
}

function mostrar(...conteudo) {
  tela.replaceChildren(...conteudo.flat(Infinity).filter((c) => c != null && c !== false));
  tela.focus();
}

function avisar(texto) {
  const el = document.getElementById('aviso');
  el.textContent = texto;
  el.classList.add('visivel');
  clearTimeout(avisar.t);
  avisar.t = setTimeout(() => el.classList.remove('visivel'), 3200);
}

async function api(metodo, rota, corpo) {
  const cabecalhos = { Accept: 'application/json' };
  if (corpo !== undefined) cabecalhos['Content-Type'] = 'application/json';
  if (sessao?.csrf && metodo !== 'GET') cabecalhos['X-CSRF'] = sessao.csrf;
  const resp = await fetch(rota, { method: metodo, headers: cabecalhos, body: corpo === undefined ? undefined : JSON.stringify(corpo), credentials: 'same-origin' });
  const dados = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const e = new Error(dados.erro || `Falha (${resp.status})`);
    e.status = resp.status;
    e.dados = dados;
    throw e;
  }
  return dados;
}

function caixaErro() {
  return h('div', { class: 'erro oculto', role: 'alert' });
}
function exibirErro(caixa, e) {
  caixa.textContent = e.message;
  caixa.classList.remove('oculto');
}

function formulario(aoEnviar, ...campos) {
  const erroEl = caixaErro();
  const form = h('form', { novalidate: true }, ...campos, erroEl);
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    erroEl.classList.add('oculto');
    const botao = form.querySelector('button[type=submit]');
    if (botao) botao.disabled = true;
    try {
      await aoEnviar(new FormData(form), form);
    } catch (e) {
      exibirErro(erroEl, e);
    } finally {
      if (botao) botao.disabled = false;
    }
  });
  return form;
}

const data = (ms) => new Date(ms).toLocaleString('pt-BR');

// ---------- navegação ----------
function desenharNav() {
  const itens = sessao && sessao.nivel !== 'nenhum'
    ? [['painel', 'Painel'], ['seguranca', 'Minha segurança'], ...(sessao.perfil.id === 'socio' ? [['admin', 'Administração']] : []), ['politica', 'Política'], ['sair', 'Sair']]
    : [['politica', 'Política'], ['entrar', 'Entrar']];
  nav.replaceChildren(...itens.map(([id, rotulo]) =>
    h('button', { type: 'button', 'aria-current': rotaAtual === id ? 'page' : false, onclick: () => ir(id) }, rotulo)));
}

async function ir(rota) {
  rotaAtual = rota;
  if (rota === 'sair') return sair();
  if (rota === 'politica') { desenharNav(); return telaPolitica(); }
  if (rota === 'entrar') { desenharNav(); return telaLogin(); }
  await atualizarSessao();
  if (!sessao) { rotaAtual = 'entrar'; desenharNav(); return telaLogin(); }
  if (sessao.nivel === 'nenhum') { desenharNav(); return ultimaEtapa?.etapa === 'cadastro' ? telaCadastro() : telaMfa(); }
  desenharNav();
  if (rota === 'seguranca') return telaSeguranca();
  if (rota === 'admin') return telaAdmin();
  return telaPainel();
}

async function atualizarSessao() {
  try {
    sessao = await api('GET', '/api/sessao');
  } catch {
    sessao = null;
  }
}

async function sair(motivo) {
  try { await api('POST', '/api/logout', {}); } catch { /* sessão já encerrada */ }
  sessao = null;
  ultimaEtapa = null;
  rotaAtual = 'entrar';
  desenharNav();
  telaLogin(motivo);
}

// Bloqueio por inatividade no navegador, alinhado ao prazo do servidor.
let timerInatividade;
function reiniciarInatividade() {
  clearTimeout(timerInatividade);
  if (!sessao || sessao.nivel === 'nenhum') return;
  timerInatividade = setTimeout(() => sair('Sessão encerrada por inatividade.'), sessao.inatividadeMin * 60 * 1000);
}
['click', 'keydown'].forEach((ev) => document.addEventListener(ev, reiniciarInatividade, { passive: true }));

// ---------- login ----------
function telaLogin(mensagem) {
  const form = formulario(async (dados) => {
    const r = await api('POST', '/api/login', { email: dados.get('email'), senha: dados.get('senha') });
    ultimaEtapa = r;
    await atualizarSessao();
    if (r.etapa === 'ok') { avisar('Dispositivo confiável reconhecido.'); return ir('painel'); }
    desenharNav();
    return r.etapa === 'cadastro' ? telaCadastro() : telaMfa();
  },
  h('label', { for: 'email' }, 'E-mail'),
  h('input', { id: 'email', name: 'email', type: 'email', autocomplete: 'username', required: true, autofocus: true }),
  h('label', { for: 'senha' }, 'Senha'),
  h('input', { id: 'senha', name: 'senha', type: 'password', autocomplete: 'current-password', required: true }),
  h('button', { class: 'botao largo', type: 'submit' }, 'Continuar'));

  mostrar(h('div', { class: 'estreito' },
    h('h1', {}, 'Entrar'),
    h('p', { class: 'sub' }, 'Portal do escritório. Depois da senha, confirme com o seu segundo fator.'),
    mensagem ? h('div', { class: 'alerta' }, mensagem) : null,
    h('div', { class: 'cartao' }, form)));
}

// ---------- segundo fator ----------
function telaMfa() {
  const m = ultimaEtapa?.metodos || { totp: sessao?.fatores?.totp, fido2: sessao?.fatores?.fido2?.length > 0, recuperacao: true };
  const principal = ultimaEtapa?.metodoPrincipal || sessao?.perfil?.metodoPrincipal;
  const opcoes = [];
  if (m.fido2) opcoes.push(['fido2', 'Chave de segurança (FIDO2)', 'Toque na chave ou use a biometria. Resistente a phishing.']);
  if (m.totp) opcoes.push(['totp', 'Aplicativo autenticador', 'Digite o código de 6 dígitos do aplicativo.']);
  if (m.recuperacao) opcoes.push(['recuperacao', 'Código de recuperação', 'Perdeu o celular ou a chave? Use um dos códigos guardados.']);
  opcoes.sort((a, b) => (b[0] === principal) - (a[0] === principal));

  mostrar(h('div', { class: 'estreito' },
    h('h1', {}, 'Segundo fator'),
    h('p', { class: 'sub' }, `Olá, ${sessao?.usuario?.nome || ''}. Confirme que é você.`),
    h('div', { class: 'cartao' },
      h('div', { class: 'metodos' }, opcoes.map(([id, titulo, texto]) =>
        h('button', { class: 'metodo', type: 'button', onclick: () => desafio(id) },
          h('strong', {}, titulo, id === principal ? ' · recomendado' : ''), h('span', {}, texto)))),
      h('div', { class: 'acoes' }, h('button', { class: 'botao claro pequeno', type: 'button', onclick: () => sair() }, 'Cancelar')))));
}

function campoLembrar() {
  return h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'lembrar' }), 'Confiar neste dispositivo (se o seu perfil permitir)');
}

async function desafio(metodo, { stepUp = false } = {}) {
  const depois = async () => { await atualizarSessao(); avisar('Identidade confirmada.'); ir(stepUp ? rotaAtual : 'painel'); };
  if (metodo === 'fido2') {
    try {
      if (!browserSupportsWebAuthn()) throw new Error('Este navegador não suporta chaves de segurança.');
      const opcoes = await api('POST', '/api/fido2/autenticacao/opcoes', {});
      const resposta = await startAuthentication({ optionsJSON: opcoes });
      await api('POST', '/api/fido2/autenticacao/verificar', { resposta, lembrar: false });
      return depois();
    } catch (e) {
      avisar(e.name === 'NotAllowedError' ? 'Operação cancelada ou tempo esgotado.' : e.message);
      if (e.status === 423 || e.status === 401) return ir('painel');
      return;
    }
  }
  const ehTotp = metodo === 'totp';
  const form = formulario(async (dados) => {
    const rota = ehTotp ? '/api/mfa/totp/verificar' : '/api/mfa/recuperacao';
    try {
      await api('POST', rota, { codigo: dados.get('codigo'), lembrar: dados.get('lembrar') === 'on' });
    } catch (e) {
      if (e.status === 423) return sair(e.message);
      throw e;
    }
    if (!ehTotp) avisar('Acesso de recuperação: cadastre um novo fator agora.');
    return ehTotp ? depois() : (await atualizarSessao(), ir('seguranca'));
  },
  h('label', { for: 'codigo' }, ehTotp ? 'Código do aplicativo' : 'Código de recuperação'),
  ehTotp
    ? h('input', { id: 'codigo', name: 'codigo', class: 'codigo', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '\\d{6}', maxlength: '6', required: true, autofocus: true })
    : h('input', { id: 'codigo', name: 'codigo', class: 'mono', placeholder: 'XXXXX-XXXXX', autocomplete: 'off', required: true, autofocus: true }),
  ehTotp && !stepUp ? campoLembrar() : null,
  h('button', { class: 'botao largo', type: 'submit' }, 'Confirmar'));

  mostrar(h('div', { class: 'estreito' },
    h('h1', {}, ehTotp ? 'Aplicativo autenticador' : 'Código de recuperação'),
    h('p', { class: 'sub' }, ehTotp ? 'Abra o Google Authenticator, Microsoft Authenticator ou similar.' : 'Cada código vale uma vez e libera só o recadastro dos seus fatores.'),
    h('div', { class: 'cartao' }, form,
      h('div', { class: 'acoes' }, h('button', { class: 'botao claro pequeno', type: 'button', onclick: () => (stepUp ? ir(rotaAtual) : telaMfa()) }, 'Voltar')))));
}

// ---------- cadastro de fatores ----------
function telaCadastro() {
  const principal = ultimaEtapa?.metodoPrincipal || sessao?.perfil?.metodoPrincipal || 'totp';
  mostrar(h('div', { class: 'estreito' },
    h('h1', {}, 'Primeiro acesso'),
    h('p', { class: 'sub' }, `A política do escritório exige segundo fator. Para o seu perfil, o método principal é a ${NOMES_METODO[principal]}.`),
    h('div', { class: 'cartao' },
      h('div', { class: 'metodos' },
        h('button', { class: 'metodo', type: 'button', onclick: () => cadastrarFido2(true) },
          h('strong', {}, 'Cadastrar chave FIDO2', principal === 'fido2' ? ' · obrigatório' : ''), h('span', {}, 'Chave USB, Windows Hello, Touch ID ou celular.')),
        h('button', { class: 'metodo', type: 'button', onclick: () => cadastrarTotp(true) },
          h('strong', {}, 'Cadastrar aplicativo autenticador', principal === 'totp' ? ' · recomendado' : ' · reserva'), h('span', {}, 'Leia o QR Code com o aplicativo do celular.'))),
      h('div', { class: 'acoes' }, h('button', { class: 'botao claro pequeno', type: 'button', onclick: () => sair() }, 'Cancelar')))));
}

async function cadastrarTotp(primeiro = false) {
  let dados;
  try { dados = await api('POST', '/api/mfa/totp/iniciar', {}); } catch (e) { return avisar(e.message); }
  const form = formulario(async (fd) => {
    const r = await api('POST', '/api/mfa/totp/confirmar', { codigo: fd.get('codigo') });
    await atualizarSessao();
    return r.codigosRecuperacao ? telaCodigos(r.codigosRecuperacao, primeiro) : (avisar('Aplicativo cadastrado.'), ir('seguranca'));
  },
  h('label', { for: 'codigo' }, 'Digite o código que apareceu no aplicativo'),
  h('input', { id: 'codigo', name: 'codigo', class: 'codigo', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '6', required: true }),
  h('button', { class: 'botao largo', type: 'submit' }, 'Ativar'));

  mostrar(h('div', { class: 'estreito' },
    h('h1', {}, 'Aplicativo autenticador'),
    h('p', { class: 'sub' }, '1. Abra o aplicativo e escolha adicionar conta. 2. Leia o QR Code. 3. Digite o código gerado.'),
    h('div', { class: 'cartao' },
      h('div', { class: 'qr' }, h('img', { src: dados.qr, width: 200, height: 200, alt: 'QR Code para cadastro no aplicativo autenticador' }),
        h('div', {}, h('p', {}, 'Sem câmera? Digite a chave:'), h('div', { class: 'segredo mono' }, dados.segredo))),
      form)));
}

async function cadastrarFido2(primeiro = false) {
  if (!browserSupportsWebAuthn()) return avisar('Este navegador não suporta chaves de segurança.');
  const apelido = primeiro ? 'Chave principal' : (window.prompt('Nome para identificar esta chave:', 'Chave reserva') || 'Chave de segurança');
  try {
    const opcoes = await api('POST', '/api/fido2/registro/opcoes', {});
    const resposta = await startRegistration({ optionsJSON: opcoes });
    const r = await api('POST', '/api/fido2/registro/verificar', { resposta, apelido });
    await atualizarSessao();
    if (r.codigosRecuperacao) return telaCodigos(r.codigosRecuperacao, primeiro);
    avisar('Chave cadastrada.');
    ir('seguranca');
  } catch (e) {
    avisar(e.name === 'InvalidStateError' ? 'Esta chave já está cadastrada.' : e.name === 'NotAllowedError' ? 'Operação cancelada ou tempo esgotado.' : e.message);
  }
}

function telaCodigos(codigos, primeiro) {
  const texto = codigos.join('\n');
  desenharNav();
  mostrar(h('div', { class: 'estreito' },
    h('h1', {}, 'Códigos de recuperação'),
    h('p', { class: 'sub' }, 'Guarde estes códigos fora do computador (impressos ou no gerenciador de senhas). Eles não serão mostrados de novo.'),
    h('div', { class: 'cartao' },
      h('div', { class: 'codigos' }, codigos.map((c) => h('span', {}, c))),
      h('div', { class: 'acoes' },
        h('button', { class: 'botao claro', type: 'button', onclick: () => navigator.clipboard.writeText(texto).then(() => avisar('Copiados.')) }, 'Copiar'),
        h('button', { class: 'botao', type: 'button', onclick: () => ir(primeiro ? 'painel' : 'seguranca') }, 'Já guardei')))));
}

// ---------- painel ----------
function seloNivel(nivel) {
  return h('span', { class: `selo ${nivel}` }, NOMES_NIVEL[nivel] || nivel);
}

function telaPainel() {
  const s = sessao;
  const cartoes = s.recursos.map((r) => {
    const trancado = !r.permitido;
    const corpo = h('div', { class: 'conteudo' });
    const cartao = h('div', { class: `cartao recurso ${trancado ? 'trancado' : ''}` },
      h('h3', {}, r.nome),
      h('div', {}, 'Exige ', seloNivel(r.nivelMinimo)),
      corpo);
    if (trancado) {
      const temChave = s.fatores.fido2.length > 0;
      corpo.append(h('p', {}, 'Bloqueado: confirme com um fator mais forte.'),
        temChave
          ? h('button', { class: 'botao pequeno', type: 'button', onclick: () => desafio('fido2', { stepUp: true }) }, 'Confirmar com chave FIDO2')
          : h('button', { class: 'botao claro pequeno', type: 'button', onclick: () => cadastrarFido2() }, 'Cadastrar chave FIDO2'));
    } else {
      corpo.append(h('button', { class: 'botao claro pequeno', type: 'button', onclick: async () => {
        try {
          const d = await api('GET', `/api/recursos/${r.id}`);
          corpo.replaceChildren(h('ul', {}, d.conteudo.map((c) => h('li', {}, c))));
        } catch (e) { avisar(e.message); }
      } }, 'Abrir'));
    }
    return cartao;
  });

  mostrar(
    h('h1', {}, `Olá, ${s.usuario.nome}`),
    h('div', { class: 'status-sessao' },
      h('span', {}, s.perfil.nome), '·', h('span', {}, 'Sessão: ', seloNivel(s.nivel)),
      s.metodo === 'dispositivo-confiavel' ? h('span', {}, '(dispositivo confiável)') : null,
      '·', h('span', {}, `Risco do perfil: ${s.perfil.risco}`)),
    h('h2', {}, 'Pendências de segurança'),
    s.pendencias.length ? s.pendencias.map((p) => h('div', { class: 'alerta' }, p)) : h('p', { class: 'sub' }, 'Nenhuma. Tudo de acordo com a política.'),
    s.nivel === 'recuperacao' ? h('div', { class: 'alerta' }, 'Você entrou com código de recuperação. Cadastre um novo fator em "Minha segurança".') : null,
    h('h2', {}, 'Sistemas do escritório'),
    h('div', { class: 'grade' }, cartoes));
}

// ---------- minha segurança ----------
function telaSeguranca() {
  const s = sessao;
  const f = s.fatores;
  const linhasChaves = f.fido2.map((c) => h('tr', {},
    h('td', {}, c.apelido), h('td', {}, data(c.criada_em)), h('td', {}, c.usada_em ? data(c.usada_em) : 'nunca'),
    h('td', {}, h('button', { class: 'botao perigo pequeno', type: 'button', onclick: async () => {
      if (!window.confirm(`Remover a chave "${c.apelido}"?`)) return;
      try { await api('DELETE', `/api/fido2/${encodeURIComponent(c.id)}`); avisar('Chave removida.'); ir('seguranca'); } catch (e) { avisar(e.message); }
    } }, 'Remover'))));

  const nivelOk = s.nivel === 'totp' || s.nivel === 'fido2';
  mostrar(
    h('h1', {}, 'Minha segurança'),
    h('p', { class: 'sub' }, `Perfil ${s.perfil.nome}. Método principal: ${NOMES_METODO[s.perfil.metodoPrincipal]}.`),
    h('div', { class: 'grade' },
      h('div', { class: 'cartao' },
        h('h3', {}, 'Aplicativo autenticador'),
        h('p', {}, f.totp ? 'Cadastrado.' : 'Não cadastrado.'),
        h('button', { class: 'botao claro pequeno', type: 'button', onclick: () => cadastrarTotp() }, f.totp ? 'Trocar de celular' : 'Cadastrar')),
      h('div', { class: 'cartao' },
        h('h3', {}, 'Códigos de recuperação'),
        h('p', {}, `${f.codigosRestantes} de 10 disponíveis.`),
        h('button', { class: 'botao claro pequeno', type: 'button', disabled: !nivelOk, onclick: async () => {
          if (!window.confirm('Os códigos antigos deixarão de valer. Continuar?')) return;
          try { const r = await api('POST', '/api/conta/codigos-recuperacao', {}); telaCodigos(r.codigosRecuperacao, false); } catch (e) { avisar(e.message); }
        } }, 'Gerar novos')),
      h('div', { class: 'cartao' },
        h('h3', {}, 'Dispositivos confiáveis'),
        h('p', {}, s.perfil.diasDispositivoConfiavel > 0 ? `Seu perfil pode pular o segundo fator por ${s.perfil.diasDispositivoConfiavel} dia(s) em dispositivo confirmado.` : 'Seu perfil sempre exige o segundo fator.'),
        h('button', { class: 'botao claro pequeno', type: 'button', disabled: !nivelOk, onclick: async () => {
          try { const r = await api('DELETE', '/api/conta/dispositivos-confiaveis'); avisar(`${r.removidos} dispositivo(s) esquecido(s).`); } catch (e) { avisar(e.message); }
        } }, 'Esquecer todos'))),
    h('h2', {}, 'Chaves FIDO2'),
    h('div', { class: 'cartao' },
      f.fido2.length ? h('div', { class: 'tabela' }, h('table', {}, h('thead', {}, h('tr', {}, ['Nome', 'Cadastrada', 'Último uso', ''].map((t) => h('th', {}, t)))), h('tbody', {}, linhasChaves)))
        : h('p', {}, 'Nenhuma chave cadastrada.'),
      h('div', { class: 'acoes' }, h('button', { class: 'botao', type: 'button', onclick: () => cadastrarFido2() }, 'Cadastrar chave'))),
    h('h2', {}, 'Trocar senha'),
    h('div', { class: 'cartao' }, formulario(async (d, form) => {
      await api('POST', '/api/conta/senha', { atual: d.get('atual'), nova: d.get('nova') });
      form.reset();
      avisar('Senha alterada. Outras sessões foram encerradas.');
    },
    h('label', { for: 'atual' }, 'Senha atual'), h('input', { id: 'atual', name: 'atual', type: 'password', autocomplete: 'current-password' }),
    h('label', { for: 'nova' }, 'Nova senha (mínimo 12 caracteres; prefira uma frase)'), h('input', { id: 'nova', name: 'nova', type: 'password', autocomplete: 'new-password' }),
    h('button', { class: 'botao', type: 'submit', disabled: !nivelOk }, 'Trocar senha'))));
}

// ---------- administração ----------
async function telaAdmin() {
  let usuarios;
  let auditoria;
  const filtro = telaAdmin.filtro || '';
  try {
    [usuarios, auditoria] = await Promise.all([api('GET', '/api/admin/usuarios'), api('GET', `/api/admin/auditoria?limite=150${filtro ? `&gravidade=${filtro}` : ''}`)]);
  } catch (e) {
    return mostrar(h('h1', {}, 'Administração'), h('div', { class: 'alerta' }, e.message),
      e.dados?.exige === 'fido2' ? h('button', { class: 'botao', type: 'button', onclick: () => desafio('fido2', { stepUp: true }) }, 'Confirmar com chave FIDO2') : null);
  }

  const acao = (u, id, rotulo, classe = 'claro') => h('button', { class: `botao ${classe} pequeno`, type: 'button', onclick: async () => {
    if (!window.confirm(`${rotulo}: ${u.email}?`)) return;
    try { await api('POST', `/api/admin/usuarios/${u.id}/${id}`, {}); avisar('Feito.'); telaAdmin(); } catch (e) { avisar(e.message); }
  } }, rotulo);

  const r = auditoria.resumo24h;
  mostrar(
    h('h1', {}, 'Administração'),
    h('p', { class: 'sub' }, `Últimas 24 h: ${r.info || 0} informativos, ${r.aviso || 0} avisos, ${r.alerta || 0} alertas.`),
    h('h2', {}, 'Contas'),
    h('div', { class: 'cartao tabela' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Nome', 'Perfil', 'TOTP', 'FIDO2', 'Situação', 'Ações'].map((t) => h('th', {}, t)))),
      h('tbody', {}, usuarios.map((u) => h('tr', {},
        h('td', {}, u.nome, h('br'), h('small', { class: 'mono' }, u.email)),
        h('td', {}, politica?.perfis[u.perfil]?.nome || u.perfil),
        h('td', { class: 'num' }, u.totp ? 'sim' : '—'),
        h('td', { class: 'num' }, String(u.chavesFido2)),
        h('td', {}, !u.ativo ? h('span', { class: 'selo nenhum' }, 'inativa') : u.bloqueado ? h('span', { class: 'selo aviso' }, 'bloqueada') : h('span', { class: 'selo totp' }, 'ativa')),
        h('td', {}, h('div', { class: 'acoes' },
          u.bloqueado ? acao(u, 'desbloquear', 'Desbloquear') : null,
          acao(u, 'resetar-mfa', 'Resetar MFA', 'perigo'),
          u.ativo ? acao(u, 'desativar', 'Desativar', 'perigo') : acao(u, 'reativar', 'Reativar')))))))),
    h('h2', {}, 'Nova conta'),
    h('div', { class: 'cartao' }, formulario(async (d, form) => {
      await api('POST', '/api/admin/usuarios', Object.fromEntries(d));
      form.reset();
      avisar('Conta criada. No primeiro login a pessoa cadastra o segundo fator.');
      telaAdmin();
    },
    h('div', { class: 'grade' },
      h('div', {}, h('label', { for: 'n-nome' }, 'Nome'), h('input', { id: 'n-nome', name: 'nome', required: true })),
      h('div', {}, h('label', { for: 'n-email' }, 'E-mail'), h('input', { id: 'n-email', name: 'email', type: 'email', required: true })),
      h('div', {}, h('label', { for: 'n-perfil' }, 'Perfil'), h('select', { id: 'n-perfil', name: 'perfil' },
        Object.entries(politica?.perfis || {}).map(([id, p]) => h('option', { value: id }, p.nome)))),
      h('div', {}, h('label', { for: 'n-senha' }, 'Senha inicial'), h('input', { id: 'n-senha', name: 'senha', type: 'password', autocomplete: 'new-password', required: true }))),
    h('button', { class: 'botao', type: 'submit' }, 'Criar conta'))),
    h('h2', {}, 'Trilha de auditoria'),
    h('div', { class: 'acoes' }, [['', 'Todos'], ['alerta', 'Alertas'], ['aviso', 'Avisos'], ['info', 'Informativos']].map(([g, rot]) =>
      h('button', { class: `botao pequeno ${filtro === g ? '' : 'claro'}`, type: 'button', onclick: () => { telaAdmin.filtro = g; telaAdmin(); } }, rot))),
    h('div', { class: 'cartao tabela', style: false }, h('table', {},
      h('thead', {}, h('tr', {}, ['Quando', 'Gravidade', 'Evento', 'Conta', 'Detalhe', 'IP'].map((t) => h('th', {}, t)))),
      h('tbody', {}, auditoria.eventos.map((e) => h('tr', {},
        h('td', {}, data(e.instante)), h('td', {}, h('span', { class: `selo ${e.gravidade}` }, e.gravidade)),
        h('td', { class: 'mono' }, e.evento), h('td', {}, e.email || '—'), h('td', {}, e.detalhe || ''), h('td', { class: 'mono' }, e.ip || '')))))));
}

// ---------- política (conteúdo do artigo) ----------
async function telaPolitica() {
  politica ||= await api('GET', '/api/politica');
  const p = politica;
  const melhorTotal = Math.max(...p.matriz.map((l) => l.total));
  mostrar(
    h('h1', {}, 'Política de acesso do escritório'),
    h('p', { class: 'sub' }, 'Resultado da comparação qualitativa dos métodos de autenticação multifator (notas de 1 a 3).'),
    h('h2', {}, 'Matriz de avaliação'),
    h('div', { class: 'cartao tabela' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Método'), p.criterios.map((c) => h('th', { class: 'num' }, c.nome)), h('th', { class: 'num' }, 'Total'), h('th', {}, 'Observação'))),
      h('tbody', {}, p.matriz.map((l) => h('tr', { class: l.total === melhorTotal && l.metodo.includes('TOTP') ? 'vencedor' : '' },
        h('td', {}, l.metodo),
        p.criterios.map((c) => h('td', { class: 'num' }, h('span', { class: `nota n${l.notas[c.id]}` }, String(l.notas[c.id])))),
        h('td', { class: 'num' }, String(l.total)),
        h('td', {}, l.observacao)))))),
    h('p', {}, 'E-mail e TOTP empatam na soma, mas o e-mail concentra senha e segundo fator na mesma caixa postal. Por isso o TOTP é o padrão da equipe, e o FIDO2, único resistente a phishing, fica com os perfis de maior risco.'),
    h('h2', {}, 'Aplicação por perfil'),
    h('div', { class: 'cartao tabela' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Perfil', 'Risco', 'Método principal', 'Dispositivo confiável', 'Medidas extras'].map((t) => h('th', {}, t)))),
      h('tbody', {}, Object.values(p.perfis).map((perfil) => h('tr', {},
        h('td', {}, perfil.nome), h('td', {}, perfil.risco), h('td', {}, seloNivel(perfil.metodoPrincipal)),
        h('td', {}, perfil.diasDispositivoConfiavel > 0 ? `${perfil.diasDispositivoConfiavel} dia(s)` : 'nunca'),
        h('td', {}, perfil.medidas.join('; '))))))),
    h('h2', {}, 'Sistemas e nível exigido'),
    h('div', { class: 'cartao tabela' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Sistema', 'Perfis', 'Nível mínimo'].map((t) => h('th', {}, t)))),
      h('tbody', {}, Object.values(p.recursos).map((r) => h('tr', {},
        h('td', {}, r.nome), h('td', {}, r.perfis.map((id) => p.perfis[id].nome).join(', ')), h('td', {}, seloNivel(r.nivelMinimo))))))));
}

// ---------- início ----------
(async () => {
  politica = await api('GET', '/api/politica').catch(() => null);
  await atualizarSessao();
  if (sessao && sessao.nivel !== 'nenhum') { reiniciarInatividade(); return ir('painel'); }
  if (sessao) await api('POST', '/api/logout', {}).catch(() => {});
  sessao = null;
  rotaAtual = 'entrar';
  desenharNav();
  telaLogin();
})();

// Mantém o timer de inatividade a cada troca de tela.
new MutationObserver(reiniciarInatividade).observe(tela, { childList: true });
