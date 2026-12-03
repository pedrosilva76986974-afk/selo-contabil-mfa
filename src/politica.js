// Fonte única da política de acesso: a matriz do artigo (Seção 4.2) e a aplicação por perfil (Seção 4.4).

const CRITERIOS = [
  { id: 'phishing', nome: 'Resistência a phishing' },
  { id: 'infraestrutura', nome: 'Infraestrutura' },
  { id: 'configuracao', nome: 'Configuração' },
  { id: 'recuperacao', nome: 'Recuperação' },
];

// Notas de 1 (desfavorável) a 3 (favorável).
const MATRIZ = [
  { metodo: 'Código por e-mail', notas: { phishing: 1, infraestrutura: 2, configuracao: 3, recuperacao: 3 },
    observacao: 'Depende da segurança da caixa postal: invadida, ela entrega senha e segundo fator juntos.' },
  { metodo: 'Código por SMS', notas: { phishing: 1, infraestrutura: 1, configuracao: 3, recuperacao: 2 },
    observacao: 'Depende da rede telefônica e está exposto à troca fraudulenta de chip (SIM swap).' },
  { metodo: 'Aplicativo TOTP', notas: { phishing: 2, infraestrutura: 3, configuracao: 2, recuperacao: 2 },
    observacao: 'Gera o código no próprio celular, sem serviço externo. Pode ser capturado durante a validade.' },
  { metodo: 'FIDO2/WebAuthn', notas: { phishing: 3, infraestrutura: 2, configuracao: 1, recuperacao: 1 },
    observacao: 'A credencial fica presa ao domínio legítimo: uma página falsa não consegue usá-la.' },
].map((linha) => ({ ...linha, total: Object.values(linha.notas).reduce((a, b) => a + b, 0) }));

// Níveis de garantia da sessão, do mais fraco ao mais forte.
const NIVEIS = { nenhum: 0, recuperacao: 1, totp: 2, fido2: 3 };

const PERFIS = {
  auxiliar: {
    nome: 'Auxiliar contábil',
    risco: 'Baixo',
    metodoPrincipal: 'totp',
    metodosAceitos: ['totp', 'fido2'],
    // Autenticação adaptativa: em dispositivo já confirmado, o segundo fator volta a ser pedido só depois deste prazo.
    diasDispositivoConfiavel: 7,
    medidas: ['Gerenciador de senhas', 'Bloqueio automático da tela'],
  },
  analista_folha: {
    nome: 'Analista de folha',
    risco: 'Médio (dados pessoais protegidos pela LGPD)',
    metodoPrincipal: 'totp',
    metodosAceitos: ['totp', 'fido2'],
    diasDispositivoConfiavel: 1,
    medidas: ['SSO com autenticação adaptativa', 'Acesso remoto apenas por VPN'],
  },
  socio: {
    nome: 'Sócio / financeiro',
    risco: 'Alto (contas bancárias e certificados digitais)',
    metodoPrincipal: 'fido2',
    // O TOTP é só a reserva: entra se a chave for perdida, mas não libera o financeiro.
    metodosAceitos: ['fido2', 'totp'],
    diasDispositivoConfiavel: 0,
    medidas: ['Duas chaves FIDO2 por pessoa', 'Códigos de recuperação guardados em cofre'],
  },
};

const RECURSOS = {
  'documentos-fiscais': { nome: 'Documentos fiscais', perfis: ['auxiliar', 'analista_folha', 'socio'], nivelMinimo: 'totp',
    conteudo: ['NF-e de serviço - competência 11/2026', 'SPED Fiscal - envio pendente', 'Guia DAS - vencimento dia 20'] },
  folha: { nome: 'Folha de pagamento', perfis: ['analista_folha', 'socio'], nivelMinimo: 'totp',
    conteudo: ['Folha 11/2026 - 42 colaboradores (fictícia)', 'eSocial S-1200 - transmitido', 'Férias a programar: 3'] },
  financeiro: { nome: 'Financeiro e certificados', perfis: ['socio'], nivelMinimo: 'fido2',
    conteudo: ['Conta corrente - saldo fictício R$ 84.300,00', 'Certificado A1 do escritório - vence em 03/2027', 'Pagamentos agendados: 5'] },
  administracao: { nome: 'Administração de acessos', perfis: ['socio'], nivelMinimo: 'fido2', conteudo: [] },
};

function nivelDe(metodo) {
  return NIVEIS[metodo] ?? 0;
}

/** Decide se uma sessão pode abrir um recurso. Devolve o motivo da recusa para o portal pedir step-up. */
function avaliarAcesso(perfil, nivelSessao, recursoId) {
  const recurso = RECURSOS[recursoId];
  if (!recurso) return { permitido: false, motivo: 'inexistente' };
  if (!recurso.perfis.includes(perfil)) return { permitido: false, motivo: 'perfil' };
  if (nivelDe(nivelSessao) < nivelDe(recurso.nivelMinimo)) {
    return { permitido: false, motivo: 'nivel', exige: recurso.nivelMinimo };
  }
  return { permitido: true };
}

function metodoAceito(perfil, metodo) {
  return PERFIS[perfil]?.metodosAceitos.includes(metodo) ?? false;
}

module.exports = { CRITERIOS, MATRIZ, NIVEIS, PERFIS, RECURSOS, avaliarAcesso, metodoAceito, nivelDe };
