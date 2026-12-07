---
name: severity-calibration
description: Critério qualitativo para decidir o que de fato merece high ou critical, com um checklist de aceitação a aplicar antes de fixar a severidade de um finding
license: Apache-2.0
metadata:
  author: anubis
  category: reporting
---

# Calibração de severidade

> Só opere sob autorização. Nada aqui tem validade fora do escopo e das RoE
> carregados em ``anubis.guard``. Alvo fora de escopo significa parar na hora.

## Quando usar
Na hora de atribuir severidade a um finding, depois que você já estabeleceu alcançabilidade e já rodou a passada de contraevidência. Serve para escolher as métricas do CVSS com honestidade, antes de montar o vetor e deixar a conta rodar.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
O CVSS cospe um número depois que você já escolheu as métricas. O trabalho difícil, e o que esta skill governa, é escolher essas métricas sem autoengano: decidir a qual faixa pertence cada classe de problema antes de encostar no vetor. A calculadora é obediente, ela só reflete o que você disser; o rigor tem de estar na escolha das entradas.

Severidade é conclusão, não ponto de partida. Calibre **depois** de confirmar alcançabilidade e de rodar a contraevidência, jamais antes.

### O teste que vale

Antes de carimbar qualquer coisa como high ou critical, responda:

> Isto seria aceito como high/critical numa triagem séria de auditoria ou bug bounty, por uma firma que bota a reputação em jogo?

Se a resposta sincera é "só se você comprar uma cadeia de suposições", não é high. Classifique a fraqueza que você provou, nunca o pior cenário que a sua imaginação consegue extrair dela.

### Critical

Reserve para quando um atacante realista obtém controle decisivo ou acesso massivo a dados, com evidência:

- RCE não autenticada, ou execução de comando/código alcançável por qualquer
  usuário em superfície exposta à internet.
- Bypass total de autenticação, ou autenticação forjável sem esforço
  (token sem assinatura aceito, `alg: none`, assinatura não verificada).
- Extração em massa de dados sensíveis de outros usuários ou tenants.
- Comprometimento de chave de assinatura, credencial de control-plane ou
  credencial de acesso amplo à infraestrutura.
- Quebra completa de isolamento cross-tenant em sistema multi-tenant.

Empurram um high para critical: dispensar autenticação, ser alcançável pela internet, exigir zero interação, ser wormable ou autorreplicável, ou atingir todos os tenants em vez de um só.

### High

- RCE autenticada, ou que exija apenas um papel comum não privilegiado.
- Escalada de privilégio cruzando uma fronteira de confiança real (usuário → admin,
  tenant → tenant, leitura → escrita em objetos protegidos).
- Falha de autorização em nível de objeto expondo ou alterando dados sensíveis de
  outros usuários em escala.
- SQL injection, ou injeção equivalente, chegando a dados reais.
- SSRF que comprovadamente alcança serviço interno, metadata de cloud ou credencial.
- Exposição de credencial sensível ou PII que o atacante de fato alcança.

### Medium

- XSS armazenado em contexto limitado, ou refletido que exige interação do usuário.
- CSRF numa ação que muda estado de forma relevante.
- Lacunas de autorização em objetos de baixo valor.
- Information disclosure que ajuda materialmente um ataque posterior.
- Findings cuja versão de alto impacto está bloqueada por uma restrição real e
  confirmada (exposição internal-only, papel privilegiado exigido, precondição estreita).

### Low / Informativo

- Headers de segurança ausentes, flags de cookie, erros verbosos.
- Self-XSS, ou XSS que exige a vítima colar um payload.
- Open redirect sem vazamento de credencial ou token.
- Rate limiting e enumeração sem impacto demonstrado.
- Lacunas de defesa em profundidade sem caminho de exploração alcançável.

### Costuma NÃO ser high nem critical

Esta lista é superestimada o tempo inteiro. Cada item precisa de circunstância incomum e demonstrada para subir de medium:

- Self-XSS e clickjacking em ações não sensíveis.
- Headers ausentes, atributos de cookie, detalhe de configuração de TLS.
- Open redirect sozinho.
- Problema teórico de memory safety sem entrada alcançável pelo atacante.
- "Poderia importar se encadeado com várias suposições não provadas."
- Qualquer coisa que já exija admin, shell ou acesso físico: se o atacante já tem
  isso, o finding agrega pouco.
- Fraqueza de gestão de sessão que exige o atacante já possuir um segredo da vítima
  (cookie roubado, link interceptado). Obter esse segredo tem custo; a não ser que o
  *mesmo* finding mostre como obtê-lo, isto tende a low/medium.
- Enumeração que só confirma a existência de conta, domínio ou versão.

### Rebaixe, não apague

Finding que se revela restrito recebe severidade menor, não sumiço silencioso. Alcançabilidade internal-only, papel privilegiado exigido ou precondição estreita são motivos para reduzir a severidade e dizer isso no relatório, nunca para retirar o finding. Do mesmo modo, evidência faltando sobre deploy ou exposição derruba a sua **confiança**, não o piso de severidade. Não trate "não confirmei que está na internet" como se fosse "é internal-only": o primeiro é um gap na sua prova, o segundo é uma restrição demonstrada, e eles pesam em lugares diferentes.

### Checklist de aceitação para high / critical

Todos precisam ser verdade. Se algum falha, desça um nível:

- [ ] O caminho de ataque é realista e in-scope - não é condição de laboratório
      nem depende de comprometimento prévio não provado.
- [ ] A posição de atacante exigida é obtível na prática, e `privileges_required` /
      `attack_complexity` do CVSS refletem isso com honestidade.
- [ ] O impacto é material e demonstrado, não afirmado - `C:H` / `I:H` significam
      leitura/escrita ampla ou sistêmica comprovada, não um único registro.
- [ ] A contraevidência não encontrou restrição que limite a exploração de forma
      relevante, ou você explicou por que a restrição não se sustenta.
- [ ] Você tem evidência concreta de alcançabilidade, não uma suposição sobre o deploy.
- [ ] Você defenderia este rating num debrief com o cliente.

### Resultado

A severidade continua saindo do vetor CVSS; esta régua só decide qual vetor é honesto. Quando o seu rating intuitivo diverge do número calculado, o lugar de olhar são as métricas, não o resultado: quase sempre uma de `privileges_required`, `attack_complexity` ou da tríade de impacto foi definida de forma otimista. Conserte a métrica que está mentindo; não sobrescreva o número final para bater com a sua intuição.

## Evidência a capturar
- Cálculo do score com a justificativa de cada métrica,
- Evidência vinculada de cada finding citado,
- Trilha de decisão (o que foi descartado e por quê).

## Saída esperada
Relatório consolidado com findings deduplicados, score calibrado e export SARIF/MD/JSON/CSV/PDF.
