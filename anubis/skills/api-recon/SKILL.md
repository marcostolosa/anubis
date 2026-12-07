---
name: api-recon
description: Recon de API em alvo autorizado - coleta de JavaScript estática e em runtime, reconstrução do mapa de rotas, árvore de permissões por papel e confronto entre três níveis de autenticação para revelar superfície escondida. Use com API REST/GraphQL/gRPC, frontend JS pesado ou uma spec OpenAPI/Postman que você queira enriquecer com rota real.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Recon de API

> Uso autorizado e nada além disso. Confirme escopo/RoE (anubis.guard) antes de coletar ou
> disparar requisição. Host fora de escopo não entra no mapa.

## Quando usar
Quando o alvo expõe API, ou quando tem uma SPA conversando com um backend. O que sai daqui alimenta a fase de exploração (`api-security-testing`, `owasp-top-10-testing`) já com rota, parâmetro e fronteira de autorização mapeados, então não rode a exploração antes de fechar este recon.

## Pré-requisitos / escopo
- Escopo com o host e o domínio de API in-scope.
- Se houver auth: um conjunto de credenciais por papel (anônimo, usuário comum,
  privilegiado) para passar pelos três gates.
- Sandbox de pé; proxy de evidência ligado para gravar todo o tráfego observado.

## Procedimento
Recon de API junta duas fontes de superfície - o que o JavaScript entrega parado e o que o app revela em uso - e depois cruza as duas com a autorização, para distinguir o que é visível de propósito do que escapa por falha de checagem.

1. **Coleta estática de JS.** Baixe os bundles, desfaça a minificação e os source maps quando eles existirem, e puxe caminho, nome de endpoint, chave de parâmetro, flag de feature e segredo embutido. Catalogue cada rota candidata que aparecer.
2. **Coleta em runtime.** Dirija o app num browser headless e grave o tráfego XHR/fetch/WebSocket pelo proxy. Rota que só surge depois do login ou de uma ação do usuário cai aqui, não na coleta estática, então exercite os fluxos de verdade.
3. **Enriquecer a spec.** Se houver OpenAPI/Postman, cruze com a rota observada e classifique cada uma como documentada, sombra (shadow) ou obsoleta (zombie).
4. **Mapa de rotas.** Normalize método, caminho, parâmetro e content-type. Agrupe por recurso e registre cada endpoint como asset no grafo.
5. **Árvore de permissões.** Para cada rota, anote o papel que deveria alcançá-la e o objeto que ela toca. Essa árvore é o chão das hipóteses de BOLA/BFLA que vêm depois.
6. **Três gates de auth.** Refaça o inventário em três níveis - sem token, com token de usuário comum e com token privilegiado. A diferença entre um gate e outro denuncia a rota que vaza por não checar autorização.

### Ferramental de apoio

- JS e rota: `katana`, `js-beautify`, `retire.js` e extrator de source map.
- Parâmetro e fuzzing de caminho: `arjun`, `ffuf`.
- Spec e replay: importador de OpenAPI/Postman; `mitmproxy` para a captura em runtime.

## Evidência a capturar
O inventário de rotas, com método, parâmetro e origem (estática/runtime/spec); a árvore de permissões por papel; e, para cada rota sensível, o par requisição/resposta que mostra como ela se comporta em cada gate de auth.

## Saída esperada
Mapa de rotas e árvore de permissões no grafo, com a classificação documentada/shadow/zombie e com a diferença entre os três gates marcada como ponto de ataque para a fase de exploração.
