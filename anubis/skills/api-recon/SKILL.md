---
name: api-recon
description: Recon de API em alvo autorizado - coleta estática e em runtime de JavaScript, reconstrução do mapa de rotas, árvore de permissões por papel e comparação entre três níveis de autenticação para expor superfície oculta. Use com APIs REST/GraphQL/gRPC, frontends JS pesados ou uma spec OpenAPI/Postman a enriquecer com rotas reais.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Recon de API

> Uso autorizado apenas. Confirme escopo/RoE (anubis.guard) antes de coletar ou
> requisitar. Hosts fora de escopo nao entram no mapa.

## Quando usar
Quando o alvo expõe APIs ou tem uma SPA conversando com backend. O resultado alimenta a exploração (`api-security-testing`, `owasp-top-10-testing`) com rotas, parâmetros e fronteiras de autorização já mapeados.

## Pré-requisitos / escopo
- Escopo com hosts/domínios de API in-scope.
- Havendo auth: um conjunto de credenciais por papel (anônimo, usuário,
  privilegiado) para percorrer os três gates.
- Sandbox ativo; proxy de evidência para gravar o tráfego observado.

## Procedimento
A recon de API combina duas fontes de superfície - o que o JavaScript revela em repouso e o que o app expõe em uso - e depois cruza as duas com a autorização, para separar o que é visível por projeto do que vaza por falha de checagem.

1. **Coleta estática de JS.** Baixe os bundles, desfaça a minificação e os source maps quando existirem, e extraia caminhos, nomes de endpoint, chaves de parâmetro, flags de feature e segredos embutidos. Catalogue cada rota candidata.
2. **Coleta em runtime.** Dirija o app num browser headless e grave o tráfego XHR/fetch/WebSocket pelo proxy. Rotas que só surgem após login ou ação do usuário aparecem aqui, não na coleta estática.
3. **Enriquecer a spec.** Havendo OpenAPI/Postman, cruze com as rotas observadas e classifique cada uma como documentada, sombra (shadow) ou obsoleta (zombie).
4. **Mapa de rotas.** Normalize método, caminho, parâmetros e content-type. Agrupe por recurso e registre cada endpoint como asset no grafo.
5. **Árvore de permissões.** Para cada rota, anote o papel esperado e o objeto que ela toca. Essa árvore é a base das hipóteses de BOLA/BFLA.
6. **Três gates de auth.** Refaça o inventário em três níveis - sem token, com token de usuário comum e com token privilegiado. O delta entre os gates aponta rotas que vazam por ausência de checagem de autorização.

### Ferramental de apoio

- JS e rotas: `katana`, `js-beautify`, `retire.js`, extratores de source map.
- Parâmetros e fuzzing de caminho: `arjun`, `ffuf`.
- Spec e replay: importadores de OpenAPI/Postman; `mitmproxy` para o runtime.

## Evidência a capturar
O inventário de rotas com método, parâmetros e origem (estática/runtime/spec); a árvore de permissões por papel; e, por rota sensível, a requisição/resposta que mostra o comportamento em cada gate de auth.

## Saída esperada
Mapa de rotas e árvore de permissões no grafo, com a classificação documentada/shadow/zombie e as diferenças entre os três gates destacadas como pontos de ataque para a fase de exploração.
