# Selo Contábil

Protótipo de portal de acesso para escritório contábil, que aplica a política de autenticação multifator (MFA) proposta no artigo *Autenticação multifator e boas práticas de acesso em um escritório*.

## O artigo

Escritórios contábeis guardam dados fiscais e de folha de pagamento, e costumam proteger o acesso só com senha. O artigo compara quatro métodos de segundo fator (código por e-mail, código por SMS, aplicativo autenticador TOTP e chave FIDO2/WebAuthn) com uma matriz de notas em quatro critérios: phishing, infraestrutura, configuração e recuperação.

Resultado da matriz: o **TOTP** e o **e-mail** empatam com 9 pontos. O TOTP vence o desempate porque, no e-mail, a mesma caixa postal guarda a senha e o segundo fator. Com isso, a política proposta é:

- **TOTP para toda a equipe**, com dispositivo confiável para reduzir o atrito no uso diário;
- **FIDO2 para os perfis de risco alto**, como sócios, que acessam o financeiro e a administração.

O protótipo implementa essa política com três perfis (auxiliar, analista de folha e sócio) e quatro sistemas. A seção de desenvolvimento e resultados está em [artigo/Seção 4 - Desenvolvimento e resultados.md](artigo/Seção%204%20-%20Desenvolvimento%20e%20resultados.md).

## Integrantes

- Arthur de Santana Oliveira Rodrigues
- Pedro Antonio Argollo da Silva
- Pedro Gabriel Santos Meneses
- Pedro Henrique Andrade Costa
- Ronaldo Barbosa dos Santos Neto
- Vinícius Santos Lisbôa
- Sérgio Roberto Santos Santana (orientador, UNIT)

## Requisitos

- [Node.js](https://nodejs.org/) 22.13 ou mais recente.
- Navegador moderno (Edge, Chrome ou Firefox).
- Para testar o FIDO2 com Windows Hello, uma chave USB ou um celular com passkey. Opcional: os demais recursos funcionam sem ela.

## Rodar com Docker (recomendado)

Não precisa instalar Node.js. Basta ter o [Docker Desktop](https://www.docker.com/products/docker-desktop/) instalado e aberto. Na pasta `cofre-mfa`:

```powershell
docker compose up --build
```

Depois abra **http://localhost:3000**. Para parar, aperte `Ctrl+C` ou rode `docker compose down`.

- Na primeira vez, o sistema cria as contas de teste e grava as senhas em `dados\contas-teste.local.md`.
- O banco fica em `dados\cofre.db`. Os dados continuam mesmo depois de parar o Docker.
- Para apagar tudo e começar do zero: `docker compose down`, apague a pasta `dados` e rode `docker compose up --build` de novo.

## Instalação

Sem Docker, na pasta do projeto:

```powershell
npm install
npm run semear
npm start
```

Depois abra **http://localhost:3000**. Use `localhost`, e não `127.0.0.1`: o FIDO2 exige a origem exata.

- `npm run semear` cria uma conta de teste por perfil e grava as senhas em `contas-teste.local.md`. Esse arquivo não vai para o git.
- `npm run semear -- --forcar` apaga tudo e recria as contas.
- `npm run ficticias` acrescenta seis contas fictícias sem apagar as existentes, com senhas em `contas-ficticias.local.md`.

| Conta | Perfil | O que testar |
| --- | --- | --- |
| `auxiliar@escritorio.test` | Auxiliar | Cadastro do aplicativo, códigos de recuperação e dispositivo confiável (7 dias) |
| `folha@escritorio.test` | Analista de folha | Acesso à folha, que o auxiliar não vê |
| `socio@escritorio.test` | Sócio | Cadastro da chave FIDO2, financeiro bloqueado com TOTP e step-up com a chave |

### Autenticador de teste

Sem celular à mão, use http://localhost:3000/autenticador.html. Cole a chave que aparece no cadastro do TOTP e ele mostra o código de 6 dígitos. As chaves ficam só no navegador, então use apenas para teste.

## Testes

```powershell
npm test
```

São 21 testes automatizados. Eles conferem o TOTP com os vetores oficiais das RFCs 4226 e 6238, a política de senha, os códigos de recuperação, a matriz do artigo e as regras de acesso por perfil. Também testam o fluxo completo da API, com banco em memória e relógio controlado.

O login com chave FIDO2 real é testado manualmente no navegador.

## Estrutura

| Caminho | Conteúdo |
| --- | --- |
| `src/` | Servidor Express, banco SQLite, TOTP, política de acesso e segurança |
| `public/` | Interface (HTML, CSS e JavaScript sem framework) |
| `scripts/` | Criação de contas de teste |
| `test/` | Testes de unidade e de fluxo |
| `artigo/` | Seção 4 do artigo e logo |

## Configuração

Variáveis opcionais:
- `PORTA` (padrão 3000)
- `COFRE_ORIGEM` (padrão `http://localhost:PORTA`)
- `COFRE_BANCO` (padrão `dados/cofre.db`)

## Limitações

- Protótipo acadêmico: não use com dados reais.
- O FIDO2 foi testado só com os testes automatizados e a recusa de respostas forjadas; o teste com chave física está pendente.
- Os nomes de contas e dados fiscais são fictícios.
