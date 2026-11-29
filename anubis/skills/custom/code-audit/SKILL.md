---
name: code-audit
description: "Auditoria de codigo orientada por arquitetura: mapeia superficies de confianca, fluxos sensiveis e classes de bug por componente antes de aprofundar"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Code Audit

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando ha acesso ao codigo-fonte e o objetivo e uma revisao de seguranca de verdade,
nao so rodar um scanner. Serve para entender como o sistema se organiza e, a partir
desse mapa, concentrar esforco nos pontos onde uma falha custa mais caro.

## Pré-requisitos / escopo
- Codebase in-scope, com permissao de leitura garantida.
- Um ponto de partida para a topologia: arquivo de build, manifesto de dependencias,
  diagrama de modulos ou o proprio layout de diretorios.

## Procedimento
A auditoria vai do geral para o especifico. Primeiro voce desenha o terreno, depois
ataca os trechos que concentram risco.

1. Levante os componentes e as fronteiras entre eles. Marque onde dado nao-confiavel
   cruza para dentro de uma zona confiavel e onde vivem os ativos sensiveis:
   autenticacao, pagamento, PII e segredos.
2. Componente a componente, liste as entradas que o atacante controla e siga cada uma
   ate os sinks que ela consegue atingir.
3. Revise com a classe de bug que faz sentido para aquele codigo em mente: injecao,
   falha de autorizacao, deserializacao, SSRF, path traversal e afins.
4. Cruze o resultado com as dependencias vulneraveis (ver `dependency-cve-scanning`).
5. Ordene os candidatos por explorabilidade contra impacto e, quando der, feche com um
   PoC.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
Um relatorio organizado por componente, com os riscos de cada um, os caminhos de fonte
ate sink que importam e a lista de findings ja priorizada.
