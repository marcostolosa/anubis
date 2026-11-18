---
name: penetration-testing
description: Fluxo-mãe de pentest do ANUBIS contra alvo autorizado (web, API, repo, URL, domínio ou IP). Orquestra recon → exploração → pós-exploração → relatório, provando cada finding com PoC e evidência vinculada. Use quando o pedido for pentest, hacking autorizado, security scan/audit ou "encontre vulnerabilidades" em um alvo dentro do escopo.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Pentest (fluxo-mãe)

> Uso autorizado apenas. Antes de qualquer ação, confirme escopo/RoE válidos
> (anubis.guard). Alvo fora de escopo = pare.

## Quando usar
Pedido de pentest/auditoria de segurança sobre um alvo autorizado.

## Pré-requisitos / escopo
- Escopo carregado e válido (cliente, alvos in-scope, janela, autorização assinada).
- Sandbox ativo; proxy de evidência de pé.

## Procedimento
1. **Recon** — enumerar superfície dentro do escopo (subdomínios, portas, rotas, params).
   Escreva assets no grafo. Skills: `api-recon`, `bbot-recon`.
2. **Modelagem** — priorizar alvos por exposição e impacto (threat_model).
3. **Exploração** — validar cada hipótese com PoC real; capturar evidência no proxy.
   Skills por classe: `owasp-top-10-testing`, `api-security-testing`.
4. **Pós-exploração** — somente dentro do escopo; documentar alcance.
5. **Relatório** — consolidar findings com CVSS + OWASP + evidência; exportar.

## Evidência a capturar
Requisição/resposta HTTP verbatim por finding; passos de reprodução; PoC executável.

## Saída esperada
Lista de findings verificados (status `verified`/`reproducible`), cada um com
severidade, CVSS, classificação OWASP e evidência vinculada. Export: SARIF/MD/PDF.
