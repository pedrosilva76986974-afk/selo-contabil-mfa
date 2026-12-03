# 4 Desenvolvimento e resultados

Esta seção descreve a escolha do segundo fator para o escritório contábil, a implementação de um protótipo que aplica a política proposta e os resultados obtidos nos testes. A escolha segue três passos: comparar os métodos com critérios explícitos, discutir o empate entre os dois primeiros colocados e aplicar a decisão a três perfis de acesso.

## 4.1 Quadro comparativo

Foram comparados quatro métodos de segundo fator disponíveis a um escritório de pequeno porte: código por e-mail, código por SMS, aplicativo autenticador (TOTP) e chave de segurança (FIDO2/WebAuthn). Os critérios vêm das principais ameaças a contas de escritório: phishing, falha da infraestrutura de entrega, erro de configuração e recuperação de acesso.

**Quadro 1 – Métodos de segundo fator e critérios de avaliação**

| Método | Ameaça principal | Vantagem | Limitação |
| --- | --- | --- | --- |
| E-mail | Invasão da caixa postal | Já existe em qualquer conta | Senha e segundo fator dependem do mesmo serviço |
| SMS | Troca fraudulenta de chip (SIM swap) | Não exige aplicativo | Depende da operadora |
| TOTP | Captura do código durante a validade | Funciona offline e é gratuito | Exige cadastro e cópia de segurança |
| FIDO2 | Perda física da chave | Resiste a páginas falsas | Exige hardware ou Windows Hello |

Fonte: elaborado pelos autores, com base em [1–4].

## 4.2 Matriz de notas

Cada método recebeu de 1 (fraco) a 3 (forte) em cada critério. Os critérios têm o mesmo peso, e o total é a soma das notas.

**Quadro 2 – Matriz de notas**

| Método | Phishing | Infraestrutura | Configuração | Recuperação | Total |
| --- | :---: | :---: | :---: | :---: | :---: |
| Código por e-mail | 1 | 2 | 3 | 3 | 9 |
| Código por SMS | 1 | 1 | 3 | 2 | 7 |
| **Aplicativo TOTP** | **2** | **3** | **2** | **2** | **9** |
| FIDO2/WebAuthn | 3 | 2 | 1 | 1 | 7 |

Fonte: elaborado pelos autores. As notas de cada célula são justificadas pelas referências [1–4] e serão revisadas com o grupo e o orientador antes da entrega.

O SMS fica atrás por depender da rede telefônica, que pode ser explorada por troca fraudulenta de chip. O FIDO2 tem a maior resistência a phishing, mas perde pontos em configuração e recuperação: uma chave perdida exige cadastro de reserva, e o cadastro inicial depende de hardware compatível.

## 4.3 Discussão: desempate entre e-mail e TOTP

Pela matriz, o TOTP e o código por e-mail empatam com 9 pontos. O empate não é resolvido pela soma, porque os dois métodos falham de formas diferentes:

- **Código por e-mail:** o segundo fator chega à mesma caixa postal que guarda a senha. Se a caixa for invadida, o invasor recebe os dois fatores juntos. A nota alta em configuração e recuperação não compensa essa dependência, que é a falha mais grave do método.
- **TOTP:** o código é gerado no próprio celular e não passa por nenhum serviço externo. Uma invasão da caixa postal não entrega o código. O risco principal é a captura durante a validade de 30 segundos, o que é mitigado com a regra de uso único do protótipo (seção 4.5).

Por isso o TOTP foi escolhido como fator para toda a equipe. A escolha não exclui o FIDO2, que é reservado a perfis de risco alto (seção 4.4).

## 4.4 Aplicação por perfil

A política foi implementada no protótipo **Selo Contábil**, um portal de acesso para escritório contábil. O acesso é liberado por sistema e por nível de autenticação, conforme o Quadro 3.

**Quadro 3 – Perfis, nível exigido e sistemas**

| Perfil | Segundo fator | Confiança em dispositivo | Sistemas que acessa |
| --- | --- | --- | --- |
| Auxiliar contábil | TOTP | 7 dias | Documentos fiscais |
| Analista de folha | TOTP | 1 dia | Documentos fiscais e folha |
| Sócio | FIDO2, com TOTP como reserva | Não é permitido | Todos, inclusive financeiro e administração |

O sistema usa autenticação adaptativa. Um sócio que entrou apenas com TOTP vê o financeiro bloqueado e é convidado a confirmar com a chave FIDO2 (step-up). Um auxiliar não vê a folha, mesmo autenticado. Três outras proteções reduzem o risco:

- **Senha sozinha não libera nada:** depois da senha, o usuário precisa confirmar o segundo fator.
- **Bloqueio por tentativas:** cinco falhas de senha, código ou chave bloqueiam a conta por 15 minutos.
- **Recuperação limitada:** os códigos de recuperação valem uma vez e só permitem cadastrar novamente um fator. Não abrem sistemas.

A resistência dos usuários, apontada na Seção 3, foi tratada com o dispositivo confiável. O auxiliar não precisa digitar o código a cada acesso no mesmo computador por 7 dias, e o analista por 1 dia. O sócio nunca tem essa opção.

## 4.5 Resultados

O protótipo foi testado de duas formas. A suíte automatizada tem 21 testes, todos aprovados. Eles verificam que o código TOTP confere com os vetores oficiais das RFCs 4226 e 6238, que um código não pode ser reutilizado, que a senha sozinha não abre nenhum sistema, que um sócio com TOTP não acessa o financeiro, que um código de recuperação vale uma vez e que o bloqueio ocorre na quinta falha. Também testamos no navegador o primeiro acesso de um auxiliar, com cadastro do aplicativo, códigos de recuperação e acesso aos documentos fiscais.

**Limitação:** o login com chave FIDO2 real, por Windows Hello ou chave USB, ainda não foi testado de ponta a ponta. Os testes automatizados verificam o desafio e a recusa de uma resposta forjada, mas não uma chave física. Essa etapa está prevista como próximo passo.

A matriz de notas reproduz o resultado da seção 4.2 e é exibida na página de política do protótipo, com o TOTP destacado como método recomendado para a equipe.

Referências [1–4]: a preencher com as fontes do artigo.
