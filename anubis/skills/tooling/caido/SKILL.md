---
name: caido
description: "Proxy de interceptacao Caido como fonte de evidencia: todo o trafego HTTP/HTTPS dos testes passa pelo Caido, um projeto por engajamento, flows exportaveis como prova."
license: Apache-2.0
metadata:
  author: anubis
  category: proxy
---

# Playbook CLI do Caido

> Operacao autorizada e so. O conteudo aqui vale exclusivamente dentro do escopo e
> do RoE carregados em ``anubis.guard``. Alvo fora de escopo: encerre na hora.

## Quando usar
Sempre. O Caido e o proxy de evidencia do engajamento: TODO o trafego HTTP/HTTPS
gerado pelos agentes (agent-browser, httpx-toolkit, scanners, requisicoes manuais)
deve atravessa-lo, para que cada par requisicao/resposta que sustenta um achado
fique capturado e pronto para exportar no relatorio. A regra pratica e simples: se
o trafego nao passou pelo Caido, ele nao existe como prova.

A ferramenta divide o CLI (``caido-cli``, que sobe a instancia e o proxy) da camada
de projeto (criada via SDK ou GraphQL). Confundir os dois leva a inventar flags que
nao existem, por isso a secao de procedimento separa com clareza o que e flag real
do CLI do que e operacao de SDK.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; o runner exporta ``HTTP_PROXY``/``HTTPS_PROXY`` apontando para o
  Caido antes de lancar os agentes.
- CA do Caido confiada no sandbox para interceptar HTTPS (somente dentro do
  sandbox).

## Procedimento
Docs oficiais:
- https://docs.caido.io/
- https://docs.caido.io/reference/cli (flags do CLI)
- https://developer.caido.io/ (SDK ``@caido/sdk-client`` para projeto/GraphQL)

Flags REAIS do CLI (conferidas na referencia oficial; nao existe ``--project`` nem
``--listen`` para o proxy - as corretas estao abaixo):
- `--proxy-listen <ADDR:PORT>`  endereco de escuta do PROXY (o que realmente importa aqui)
- `-l, --listen <ADDR:PORT>`    endereco de escuta geral da instancia
- `--no-open`                   nao abre aba de navegador (modo headless)
- `--data-path <DIR>`           diretorio de dados da instancia (isola cada run)
- `--import-ca-cert <PATH>` / `--import-ca-cert-pass <PASS>`  importa a CA
- `--allow-guests`              permite login como guest

Fluxo canonico:
- Suba o Caido headless com o proxy numa porta local:
  `caido-cli --no-open --proxy-listen 127.0.0.1:8080 --data-path <dir-do-run>`
  Use um ``--data-path`` distinto por run para nao misturar dados de engajamentos
  diferentes na mesma instancia.
- Garanta que os clientes usem o proxy (o runner ja exporta isto):
  `export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080`
- Ferramentas que aceitam proxy explicito devem receber a flag correspondente, para
  nao furar a captura dependendo so da variavel de ambiente:
  - httpx-toolkit: `httpx-toolkit -http-proxy http://127.0.0.1:8080 ...`
  - nuclei: `nuclei -proxy http://127.0.0.1:8080 ...`
  - agent-browser: usa ``HTTP(S)_PROXY`` automaticamente.
- Ao fechar um achado, exporte os flows relevantes do projeto como evidencia bruta,
  guardando request e response juntos.

Projeto por engajamento (IMPORTANTE - nao e flag de CLI):
- Criar ou selecionar um projeto NAO esta disponivel como flag do ``caido-cli``.
  Isso e feito pelo SDK ``@caido/sdk-client`` ou pela API GraphQL da instancia. Nao
  tente passar ``--project``: a flag nao existe.
- O modo headless/servidor exige um plano Caido Teams (registration key) mais PAT;
  a configuracao dessas credenciais fica no portal (Configuracoes > Caido). Sem
  elas, o proxy de evidencia padrao passa a ser o mitmproxy in-sandbox.

Regras de uso:
- Um projeto Caido por engajamento; nunca misture trafego de alvos diferentes no
  mesmo projeto.
- Nunca desligue o proxy no meio do teste: trafego sem captura nao vira evidencia e
  nao da para reconstruir depois.
- Correlacione cada finding ao(s) flow(s) que o provam (request + response), nao
  apenas ao fato de o achado existir.
- Para alvos que quebram com proxy (pinning, mTLS), registre a excecao e capture a
  evidencia por outro meio, por exemplo o mitmproxy, documentando o motivo.

Em caso de duvida, consulte a referencia oficial do CLI acima (jamais invente flags).

## Evidência a capturar
- Flows (requisicao + resposta) do projeto Caido que sustentam cada achado,
- Timestamp e o projeto/engajamento de origem,
- Export do projeto anexado ao finding no ``exploration_graph``.

## Saída esperada
Projeto Caido do engajamento com todo o trafego capturado e flows exportados por
achado, prontos para anexar como evidencia no relatorio.
