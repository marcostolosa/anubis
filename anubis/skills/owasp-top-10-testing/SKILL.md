---
name: owasp-top-10-testing
description: Varredura sistematica do OWASP Top 10 (2021) contra uma aplicacao web autorizada. Trata cada uma das dez categorias como uma entrada de cobertura (coberta, nao aplicavel ou bloqueada) e prova cada hipotese com PoC. Use para garantir amplitude num pentest web ou como checklist auditavel de classes de risco.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Cobertura OWASP Top 10 (2021)

> Uso autorizado apenas. Confirme escopo/RoE (anubis.guard). Esta skill garante
> amplitude: cada categoria vira uma entrada de cobertura, coberta ou justificada.

## Quando usar
Na fase de exploracao de um app web, para fechar as dez categorias do Top 10.
Funciona junto com `web-app-penetration-testing` (o fluxo) e com as skills de
classe, que trazem o detalhe de cada tecnica.

## Pré-requisitos / escopo
- Superficie ja mapeada pela fase de recon (rotas, parametros, papeis).
- Credenciais por papel sempre que o app tiver autenticacao.
- Sandbox e proxy de evidencia ativos.

## Procedimento
A logica e a mesma para cada categoria: levante hipoteses, teste, prove o que
confirmar e registre o resultado como cobertura no grafo (coberta, nao aplicavel
ou bloqueada com justificativa). Nunca deixe uma categoria sem entrada.

1. **A01 - Controle de acesso quebrado.** IDOR, BFLA, travessia de caminho,
   cruzamento de tenant, metodo HTTP forcado.
2. **A02 - Falhas criptograficas.** Dado sensivel em claro, TLS fraco, segredo em
   repouso, token previsivel.
3. **A03 - Injecao.** SQL/NoSQL, comando, LDAP, SSTI, e XSS como injecao no
   cliente.
4. **A04 - Design inseguro.** Fluxo de negocio sem limite, ausencia de rate limit,
   recuperacao de conta fraca - avaliado por projeto, nao como bug pontual.
5. **A05 - Ma configuracao.** Header ausente, painel exposto, erro verboso,
   default de fabrica, diretorio aberto.
6. **A06 - Componentes vulneraveis/desatualizados.** Biblioteca ou servico com CVE
   conhecida; confirme versao e caminho de alcance antes de reportar.
7. **A07 - Falhas de identificacao e autenticacao.** Brute force sem limite,
   credencial fraca, sessao mal gerida, MFA contornavel.
8. **A08 - Falhas de integridade de software e dados.** Deserializacao insegura,
   update sem verificacao de assinatura, dependencia de fonte nao confiavel.
9. **A09 - Falhas de logging e monitoramento.** Acao sensivel sem trilha; serve
   como contexto de impacto - confirme pelo comportamento observado.
10. **A10 - SSRF.** Parametro que busca URL; teste alcance a servico interno e a
    metadados de nuvem, dentro do escopo.

## Scripts de referência
- Sinal amplo: `nuclei` com templates por categoria.
- Classe especifica: `sqlmap`, `dalfox`, scanners de header, `trivy` (A06).
- Replay e mutacao: `mitmproxy`.

## Evidência a capturar
Por finding: requisicao/resposta verbatim, passos de reproducao, categoria OWASP
e, quando houver, o PoC. Por categoria: a entrada de cobertura com seu resultado.

## Saída esperada
Findings verificados classificados por categoria OWASP (com severidade, CVSS e
evidencia) e um mapa de cobertura das dez categorias, cada uma marcada como
coberta, nao aplicavel ou bloqueada com justificativa.
