---
name: penetration-testing
description: Fluxo-mae de pentest do ANUBIS sobre um alvo autorizado (web, API, repo, URL, dominio ou IP). Encadeia recon, exploracao, pos-exploracao e relatorio, provando cada finding com PoC e evidencia vinculada. Use para pedidos de pentest, hacking autorizado, security scan/audit ou "encontre vulnerabilidades" num alvo dentro do escopo.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Pentest (fluxo-mãe)

> Uso autorizado apenas. Antes de qualquer ação, confirme escopo/RoE válidos
> (anubis.guard). Alvo fora de escopo = pare.

## Quando usar
Quando o pedido e um pentest ou auditoria de seguranca sobre um alvo autorizado,
e voce precisa de um fio condutor ponta a ponta em vez de uma tecnica isolada.

## Pré-requisitos / escopo
- Escopo carregado e valido: cliente, alvos in-scope, janela e autorizacao
  assinada.
- Sandbox ativo e proxy de evidencia de pe.

## Procedimento
1. **Recon.** Enumere a superficie dentro do escopo (subdominios, portas, rotas,
   parametros) e grave os assets no grafo. Skills: `api-recon`, `bbot-recon`.
2. **Modelagem.** Priorize os alvos por exposicao e impacto (threat_model) antes
   de gastar budget com exploracao.
3. **Exploracao.** Valide cada hipotese com PoC real e capture a evidencia no
   proxy. Skills por classe: `owasp-top-10-testing`, `api-security-testing`.
4. **Pos-exploracao.** Somente dentro do escopo; documente ate onde o acesso
   alcanca.
5. **Relatorio.** Consolide os findings com CVSS, classe OWASP e evidencia, e
   exporte.

## Evidência a capturar
Para cada finding: o par requisicao/resposta HTTP verbatim, os passos de
reproducao e um PoC executavel.

## Saída esperada
A lista de findings verificados (status `verified`/`reproducible`), cada um com
severidade, CVSS, classificacao OWASP e evidencia vinculada. Export em
SARIF/MD/PDF.
