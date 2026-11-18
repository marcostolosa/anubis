---
name: api-recon
description: Recon de API contra alvo autorizado. Faz harvest estatico e em runtime de JavaScript, reconstroi o mapa de rotas, deriva a arvore de permissoes por papel e aplica os tres gates de autenticacao (nao autenticado, autenticado como usuario comum, autenticado como privilegiado) para revelar superficie oculta. Use quando o alvo expuser APIs REST/GraphQL/gRPC, houver um frontend JS pesado a dissecar, ou existir uma spec OpenAPI/Postman a enriquecer com rotas reais.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Recon de API

> Uso autorizado apenas. Confirme escopo/RoE (anubis.guard) antes de coletar ou
> requisitar. Hosts fora de escopo nao entram no mapa.

## Quando usar
Alvo com APIs ou SPA que conversa com um backend. Alimenta a exploracao
(`api-security-testing`, `owasp-top-10-testing`) com rotas, parametros e as
fronteiras de autorizacao ja mapeadas.

## Pré-requisitos / escopo
- Escopo com hosts/dominios de API in-scope.
- Quando houver auth: um conjunto de credenciais por papel (anonimo, usuario,
  privilegiado) para percorrer os tres gates.
- Sandbox ativo; proxy de evidencia para gravar o trafego observado.

## Procedimento
1. **Harvest estatico de JS.** Baixe os bundles, reverta minificacao e source
   maps quando existirem, e extraia caminhos, nomes de endpoint, chaves de
   parametro, flags de feature e segredos embutidos. Catalogue cada rota candidata.
2. **Harvest em runtime.** Dirija o app em um browser headless e grave o trafego
   XHR/fetch/WebSocket pelo proxy. Rotas que so aparecem apos login ou acao do
   usuario entram aqui, nao no harvest estatico.
3. **Enriquecer a spec.** Se houver OpenAPI/Postman, cruze com as rotas
   observadas; marque o que esta documentado, o que e sombra (shadow) e o que
   esta obsoleto (zombie).
4. **Mapa de rotas.** Normalize metodo, caminho, parametros e content-type.
   Agrupe por recurso e registre cada endpoint como asset no grafo.
5. **Arvore de permissoes.** Para cada rota, anote o papel esperado e o objeto
   que ela toca. Essa arvore e a base das hipoteses de BOLA/BFLA.
6. **Tres gates de auth.** Repita o inventario em tres niveis: sem token, com
   token de usuario comum e com token privilegiado. O delta entre os gates revela
   rotas que vazam por falta de checagem de autorizacao.

## Scripts de referência
- JS e rotas: `katana`, `js-beautify`, `retire.js`, extractores de source map.
- Parametros e fuzzing de caminho: `arjun`, `ffuf`.
- Spec e replay: importadores de OpenAPI/Postman; `mitmproxy` para runtime.

## Evidência a capturar
O inventario de rotas com metodo, parametros e origem (estatica/runtime/spec); a
arvore de permissoes por papel; e, por rota sensivel, a requisicao/resposta que
mostra o comportamento em cada gate de auth.

## Saída esperada
Mapa de rotas e arvore de permissoes no grafo, com a classificacao
documentada/shadow/zombie e as diferencas entre os tres gates destacadas como
pontos de ataque para a fase de exploracao.
