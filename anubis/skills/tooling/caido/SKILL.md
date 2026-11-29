---
name: caido
description: "Proxy de interceptacao Caido como fonte de evidencia: todo o trafego HTTP/HTTPS dos testes passa pelo Caido, um projeto por engajamento, flows exportaveis como prova."
license: Apache-2.0
metadata:
  author: anubis
  category: proxy
---

# Playbook CLI do Caido

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sempre. O Caido e o proxy de evidencia do engajamento: TODO trafego HTTP/HTTPS
gerado pelos agentes (agent-browser, httpx-toolkit, scanners, requisicoes manuais)
deve passar por ele, para que cada requisicao/resposta que sustenta um achado fique
capturada e exportavel para o relatorio.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; o runner exporta ``HTTP_PROXY``/``HTTPS_PROXY`` apontando
  para o Caido antes de lancar os agentes.
- CA do Caido confiada no sandbox para interceptar HTTPS (somente dentro do sandbox).

## Procedimento
Docs oficiais:
- https://docs.caido.io/
- https://docs.caido.io/reference/cli (flags do CLI)
- https://developer.caido.io/ (SDK ``@caido/sdk-client`` para projeto/GraphQL)

Flags REAIS do CLI (conferidas na referencia oficial; nao existe ``--project``
nem ``--listen`` para o proxy - estes abaixo sao os corretos):
- `--proxy-listen <ADDR:PORT>`  endereco de escuta do PROXY (o que importa aqui)
- `-l, --listen <ADDR:PORT>`    endereco de escuta geral
- `--no-open`                   nao abre aba de navegador (headless)
- `--data-path <DIR>`           diretorio de dados da instancia (isola por run)
- `--import-ca-cert <PATH>` / `--import-ca-cert-pass <PASS>`  importa a CA
- `--allow-guests`             permite login como guest

Fluxo canonico:
- Suba o Caido headless com o proxy numa porta local:
  `caido-cli --no-open --proxy-listen 127.0.0.1:8080 --data-path <dir-do-run>`
- Garanta que os clientes usem o proxy (o runner ja exporta isto):
  `export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080`
- Ferramentas que aceitam proxy explicito devem receber a flag correspondente:
  - httpx-toolkit: `httpx-toolkit -http-proxy http://127.0.0.1:8080 ...`
  - nuclei: `nuclei -proxy http://127.0.0.1:8080 ...`
  - agent-browser: usa ``HTTP(S)_PROXY`` automaticamente.
- Ao fechar um achado, exporte os flows relevantes do projeto como evidencia bruta.

Projeto por engajamento (IMPORTANTE - nao e flag de CLI):
- Criar/selecionar um projeto NAO esta disponivel como flag do ``caido-cli``. Isso
  e feito pelo SDK ``@caido/sdk-client`` (ou pela API GraphQL da instancia).
- O modo headless/servidor exige um plano Caido Teams (registration key) + PAT; a
  configuracao dessas credenciais fica no portal (Configuracoes > Caido). Sem elas,
  o proxy de evidencia padrao e o mitmproxy in-sandbox.

Regras de uso:
- Um projeto Caido por engajamento; nao misture trafego de alvos diferentes.
- Nunca desligue o proxy no meio do teste: trafego sem captura nao vira evidencia.
- Correlacione cada finding ao(s) flow(s) que o provam (request + response).
- Para alvos que quebram com proxy, registre a excecao e capture a evidencia por outro meio (ex: mitmproxy).

Em caso de duvida, consulte a referencia oficial do CLI acima (jamais invente flags).

## Evidência a capturar
- Flows (requisicao + resposta) do projeto Caido que sustentam cada achado,
- Timestamp e o projeto/engajamento de origem,
- Export do projeto anexado ao finding no ``exploration_graph``.

## Saída esperada
Projeto Caido do engajamento com todo o trafego capturado e flows exportados por
achado, prontos para anexar como evidencia no relatorio.
