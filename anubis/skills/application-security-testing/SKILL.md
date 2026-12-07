---
name: application-security-testing
description: "Avaliacao de AppSec fim a fim (web/API/mobile/thick client) cobrindo authn/authz, logica de negocio, injecao e exposicao de dados, com orquestracao das skills especificas"
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Application Security Testing

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo é uma aplicação inteira (ou um produto com vários ativos), e não um
endpoint isolado, e você ainda não sabe qual tipo de teste cada parte pede. O
papel desta skill é de maestro: escolher o teste certo por ativo, rodá-lo e
entregar um único plano priorizado. Não é sair rodando tudo na profundidade
máxima; é decidir onde cada esforço vale.

## Pré-requisitos / escopo
- Engajamento com escopo e janela válidos em ``anubis.guard.scope``.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Prefira ambiente de teste (staging) a produção: os agentes disparam payloads
  reais e podem alterar dados.

## 1. Mapeie os ativos
Antes de varrer qualquer coisa, pergunte (ou leia do repositório) e anote:

- **Fonte** - um repo, um monorepo, vários serviços? Quais linguagens/frameworks?
- **Ambientes no ar** - existe staging? Produção pública? Só um dev server local?
- **APIs** - REST, GraphQL, gRPC? Há schema (OpenAPI/GraphQL)?
- **Autenticação** - dá para conseguir duas contas de teste em tenants
  diferentes? A maioria dos bugs de alto impacto depende delas.
- **Restrições** - caminhos fora de escopo, se produção pode ser tocada, limites
  de budget e de relógio.

Se não há staging e produção está vedada, diga isso logo: a revisão só de código
ainda rende muito, mas não comprova explorabilidade contra o app vivo. Deixar
essa limitação clara no começo evita vender como "testado" o que ficou só no
papel.

## 2. Escolha o teste certo por ativo
| Ativo | Skill a usar |
| --- | --- |
| Repositório ou working tree | `find-vulnerabilities-in-code` |
| App web ou staging no ar | `web-app-penetration-testing` |
| API REST/GraphQL/gRPC | `api-security-testing` |
| Avaliação mapeada ao OWASP | `owasp-top-10-testing` |
| Cada pull request, contínuo | `ci-security-scanning` |
| Engajamento gerenciado multi-alvo | `managed-pentesting` |

Cada uma dessas skills já traz os flags, o trato de credencial e a leitura de
resultado próprios dela. Não reescreva as instruções delas aqui; chame a skill e
siga o que ela diz.

Sequência de uma primeira avaliação:
1. Revise o código. É a passada mais barata e já desenha o modelo de
   autorização, que orienta todo o resto.
2. Faça pentest no staging com credenciais, passando o repo como segundo alvo
   para os agentes manterem o contexto da fonte.
3. Adicione o scan de CI, para que regressão futura seja pega sem precisar de
   outra passada manual.

Rode um ativo por vez e leia cada relatório antes de abrir o próximo. O que a
revisão de código achou deixa a passada dinâmica muito mais afiada - use um para
mirar o outro.

## 3. Consolide em um plano único
Junte os findings de todas as rodadas numa lista só e ordene por IMPACTO PROVADO,
não pela severidade bruta que o scanner cuspiu:
1. Exploits validados alcançáveis sem autenticação.
2. Falhas cross-tenant ou de escalonamento de privilégio validadas.
3. Falhas validadas que exigem conta autenticada.
4. Observações não provadas (configuração, dependência, hardening) - marque
   como tais e nunca as apresente como vulnerabilidade confirmada.

Deduplique: a mesma causa-raiz costuma aparecer dos dois lados, na revisão de
código e no pentest vivo. Uma linha, não duas.

## 4. Seja honesto sobre a cobertura
Diga em claro o que NÃO foi testado: ativo sem staging, categoria que uma passada
black-box não alcança (logging/alerta, integridade de cadeia de suprimento,
design inseguro) e qualquer rodada que bateu no teto de budget/turnos antes de
terminar. Conjunto vazio vindo de varredura truncada não é atestado de saúde -
é só varredura truncada, e tem que ser dito como tal.

## Procedimento (por camada de risco)
1. Mapeie a superfície: rotas, parâmetros, papéis, fluxos de autenticação, uploads e integrações.
2. AuthN/AuthZ: sessão, tokens (JWT/OAuth) e privilégio vertical/horizontal (ver `idor`, `broken-function-level-authorization`).
3. Injeção e processamento: `sql-injection`, `nosql-injection`, `ssti`, `xxe`, `ssrf`, `rce`, conforme a stack.
4. Lógica de negócio: pagamento, cupons, limites e race conditions (`business-logic`, `race-conditions`).
5. Exposição e configuração: `information-disclosure`, headers, CORS e segredos.
6. Comprove cada finding com PoC e evidência vinculada; sem prova, não sinalize.

Fechada a lista, remedie com `fix-vulnerabilities`, que reexecuta o teste contra
cada correção para provar que o exploit deixou de funcionar - correção sem
reteste não é correção.

## Evidência a capturar
Evidência verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao
finding; sem evidência, não marque como provado.

## Saída esperada
Findings provados com severidade/CVSS/OWASP e evidência; cobertura por área de
risco no dual-graph; um plano de remediação único, ordenado por impacto provado.
