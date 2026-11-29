---
name: testssl
description: "Auditoria de TLS/SSL com o testssl.sh: protocolos e cifras fracas, certificado, e vulnerabilidades conhecidas (Heartbleed, ROBOT, etc.) de um servico HTTPS/TLS."
license: Apache-2.0
metadata:
  author: anubis
  category: scanner
---

# Playbook CLI do testssl.sh

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Avaliar a configuracao TLS de qualquer servico com HTTPS/TLS (443, mas tambem 8443,
SMTPS, IMAPS): protocolos obsoletos (SSLv3/TLS1.0), cifras fracas, problemas de
certificado e CVEs de TLS. Use no fingerprint e sempre que um finding depender da
postura de criptografia em transito.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host in-scope.
- `testssl.sh` no sandbox. Confirme com `testssl.sh --version`.

## Procedimento
```
testssl.sh https://<alvo>                    # auditoria completa (protocolos, cifras, cert, vulns)
testssl.sh <alvo>:443                         # host:porta direto
testssl.sh --severity HIGH https://<alvo>     # so o que for HIGH+ (menos ruido)
testssl.sh -U https://<alvo>                   # foca o bloco de vulnerabilidades (Heartbleed, ROBOT...)
testssl.sh --jsonfile tls.json https://<alvo> # salva estruturado
testssl.sh --sneaky --quiet https://<alvo>    # menos barulho/headers
```
Regras de uso:
- E so leitura (nao explora); seguro, mas pode ser lento - use `--severity` para focar.
- Para STARTTLS: `testssl.sh -t smtp <alvo>:25` (ou imap/pop3/ftp/xmpp conforme o servico).
- Correlacione os achados ao impacto real (ex.: TLS1.0 exposto, cifra RC4, cert expirado).

## Evidência a capturar
- A linha do testssl com a classificacao (ex.: `VULNERABLE`, protocolo/cifra + severidade)
  e o host:porta; o JSON quando possivel, timestamp, vinculado ao finding.

## Saída esperada
Postura TLS do servico: protocolos/cifras fracos, problemas de certificado e CVEs de
TLS aplicaveis, priorizados por severidade e registrados no grafo.
