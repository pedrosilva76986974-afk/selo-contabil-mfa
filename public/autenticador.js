// Autenticador TOTP de teste (RFC 6238: SHA-1, 6 dígitos, 30 s), com Web Crypto.
// Guarda as chaves no localStorage deste navegador: serve só para testar o Selo Contábil.
const CHAVE_LS = 'cofre-autenticador';
const ALFABETO = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const $ = (id) => document.getElementById(id);
const carregar = () => JSON.parse(localStorage.getItem(CHAVE_LS) || '[]');
const salvar = (contas) => localStorage.setItem(CHAVE_LS, JSON.stringify(contas));

function deBase32(texto) {
  const limpo = texto.toUpperCase().replace(/[\s=-]/g, '');
  if (!limpo || /[^A-Z2-7]/.test(limpo)) throw new Error('A chave só pode ter letras A–Z e números 2–7.');
  let bits = 0, valor = 0;
  const saida = [];
  for (const c of limpo) {
    valor = (valor << 5) | ALFABETO.indexOf(c);
    bits += 5;
    if (bits >= 8) { saida.push((valor >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(saida);
}

async function gerarCodigo(segredo, passo) {
  const chave = await crypto.subtle.importKey('raw', deBase32(segredo), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const contador = new ArrayBuffer(8);
  new DataView(contador).setUint32(4, passo);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', chave, contador));
  const i = mac[19] & 15;
  const numero = ((mac[i] & 127) << 24) | (mac[i + 1] << 16) | (mac[i + 2] << 8) | mac[i + 3];
  return String(numero % 1e6).padStart(6, '0');
}

function el(tag, attrs = {}, ...filhos) {
  const n = document.createElement(tag);
  Object.entries(attrs).forEach(([k, v]) => (k.startsWith('on') ? n.addEventListener(k.slice(2), v) : n.setAttribute(k, v)));
  n.append(...filhos);
  return n;
}

function desenhar() {
  const contas = carregar();
  $('vazio').hidden = contas.length > 0;
  $('lista').replaceChildren(...contas.map((c, i) => el('li', { class: 'aut-item', 'data-i': i },
    el('span', { class: 'conta' }, c.nome),
    el('button', { type: 'button', onclick: () => remover(i) }, 'Remover'),
    el('span', { class: 'codigo', title: 'Clique para copiar', onclick: (e) => navigator.clipboard?.writeText(e.target.textContent) }, '······'),
    el('span', {}),
    el('div', { class: 'barra' }, el('span')),
  )));
  atualizar();
}

async function atualizar() {
  const agora = Date.now() / 1000;
  const passo = Math.floor(agora / 30);
  const resta = 30 - (agora % 30);
  const contas = carregar();
  for (const item of $('lista').children) {
    const c = contas[item.dataset.i];
    item.querySelector('.codigo').textContent = (await gerarCodigo(c.segredo, passo)).replace(/(\d{3})/, '$1 ');
    const barra = item.querySelector('.barra span');
    barra.style.width = `${(resta / 30) * 100}%`;
    barra.classList.toggle('fim', resta < 6);
  }
}

function remover(i) {
  const contas = carregar();
  if (!confirm(`Remover ${contas[i].nome}?`)) return;
  contas.splice(i, 1);
  salvar(contas);
  desenhar();
}

$('form-conta').addEventListener('submit', (e) => {
  e.preventDefault();
  const segredo = $('chave').value.toUpperCase().replace(/[\s=-]/g, '');
  try { deBase32(segredo); } catch (err) { $('erro').textContent = err.message; $('erro').hidden = false; return; }
  $('erro').hidden = true;
  salvar([...carregar(), { nome: $('nome').value.trim(), segredo }]);
  e.target.reset();
  desenhar();
});

desenhar();
setInterval(atualizar, 1000);
