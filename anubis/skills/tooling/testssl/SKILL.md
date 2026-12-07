---
name: testssl
description: "Auditoria de TLS/SSL com o testssl.sh: protocolos e cifras fracas, problemas de certificado e vulnerabilidades conhecidas (Heartbleed, ROBOT, etc.) de qualquer servico HTTPS/TLS, incluindo STARTTLS."
license: Apache-2.0
metadata:
  author: anubis
  category: scanner
---

# Playbook CLI do testssl.sh

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Para radiografar a postura de criptografia em transito de um servico. Serve para
qualquer coisa que fale TLS, nao so a 443: 8443, SMTPS, IMAPS, POPS, um broker, um
painel administrativo em porta alta. Eu puxo essa skill no fingerprint e sempre
que um finding depender da configuracao TLS: protocolo obsoleto (SSLv3/TLS1.0),
cifra fraca (RC4, export, NULL), certificado vencido ou com cadeia quebrada, e
CVEs classicas de TLS (Heartbleed, ROBOT, CCS Injection, entre outras).

Vantagem pratica: e read-only por padrao e nao explora nada, entao da pra rodar
cedo sem risco de derrubar o servico. O custo e que a auditoria completa e lenta;
por isso eu foco com `--severity` ou `-U` quando so quero o que importa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host
  precisa estar in-scope.
- `testssl.sh` disponivel no sandbox. Confirme com `testssl.sh --version`.
- Conectividade ate a porta TLS do alvo (lembre que por tras de proxy/WAF o
  resultado pode refletir o intermediario, nao o servidor de origem).

## Procedimento
Docs oficiais:
- https://testssl.sh/
- https://github.com/testssl/testssl.sh

```
testssl.sh https://<alvo>                     # auditoria completa (protocolos, cifras, cert, vulns)
testssl.sh <alvo>:443                          # host:porta direto
testssl.sh --severity HIGH https://<alvo>      # so o que for HIGH+ (menos ruido)
testssl.sh -U https://<alvo>                    # foca o bloco de vulnerabilidades (Heartbleed, ROBOT...)
testssl.sh -p https://<alvo>                    # so a checagem de protocolos (SSLv2..TLS1.3)
testssl.sh -S https://<alvo>                    # so os defaults do servidor (cert, cadeia, OCSP)
testssl.sh --jsonfile tls.json https://<alvo>  # salva estruturado (JSON)
testssl.sh --jsonfile-pretty tls.json https://<alvo>  # JSON legivel por humano
testssl.sh --csvfile tls.csv https://<alvo>    # salva em CSV
testssl.sh --sneaky --quiet https://<alvo>     # menos barulho/headers e sem o banner
testssl.sh --fast https://<alvo>               # pula parte das cifras para ir mais rapido
```

Flags de alto sinal:
- `--severity <LOW|MEDIUM|HIGH|CRITICAL>` so reporta findings na faixa indicada
  para cima; e o corte mais rapido de ruido.
- `-U` / `--vulnerable` roda o bloco completo de testes de vulnerabilidade TLS.
- `-p` / `--protocols` testa so os protocolos (SSLv2, SSLv3, TLS 1.0..1.3).
- `-S` / `--server-defaults` inspeciona certificado, cadeia, validade e OCSP.
- `-P` / `--server-preference` mostra a preferencia de cifra do servidor.
- `-t <protocolo>` / `--starttls <protocolo>` testa servicos com STARTTLS.
- `--jsonfile <file>` / `--jsonfile-pretty <file>` saida estruturada em JSON.
- `--csvfile <file>` / `--htmlfile <file>` saida em CSV ou HTML.
- `--sneaky` usa um user-agent menos obvio; `--quiet` tira o banner.
- `--fast` acelera pulando parte da enumeracao de cifras.
- `--ip <ip>` fixa o IP a testar (util quando o DNS resolve para varios ou atras
  de balanceador); `-4`/`-6` forcam a familia de endereco.
- `--openssl <path>` aponta um openssl especifico (algumas checagens de cifra
  legada dependem de um openssl mais antigo).

Regras de uso:
- E so leitura (nao explora); seguro, mas pode ser lento. Use `--severity` ou os
  blocos focados (`-p`, `-S`, `-U`) para nao gastar o budget em auditoria inteira
  quando voce so quer uma resposta.
- Para STARTTLS, escolha o protocolo certo: `testssl.sh -t smtp <alvo>:25` (e
  tambem `imap`, `pop3`, `ftp`, `xmpp`, `ldap`, `mysql`, `postgres`, conforme o
  servico roda).
- Correlacione o achado ao impacto real: TLS1.0 exposto, cifra RC4 aceita,
  certificado expirado ou autoassinado, Heartbleed respondendo. Postura ruim so
  vira finding com o impacto nomeado.
- Salve sempre o JSON (`--jsonfile`) para anexar ao finding; a tela e volatil.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- A linha do testssl com a classificacao (ex.: `VULNERABLE`, ou protocolo/cifra
  mais severidade) e o host:porta.
- O arquivo JSON quando possivel, com timestamp e versao da ferramenta
  (`testssl.sh --version`), vinculado ao finding no grafo.

## Saída esperada
Postura TLS do servico: protocolos e cifras fracos, problemas de certificado e
CVEs de TLS aplicaveis, priorizados por severidade e registrados no grafo com o
impacto real nomeado.
