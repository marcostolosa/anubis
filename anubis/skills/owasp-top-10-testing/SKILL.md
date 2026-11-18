---
name: owasp-top-10-testing
description: Cobertura sistematica do OWASP Top 10 (2021) contra uma aplicacao web autorizada. Percorre as dez categorias (controle de acesso quebrado, falhas criptograficas, injecao, design inseguro, ma configuracao, componentes vulneraveis, falhas de identificacao/autenticacao, falhas de integridade de software/dados, falhas de logging/monitoramento e SSRF), provando cada hipotese com PoC e marcando a cobertura por categoria. Use para garantir amplitude de cobertura em um pentest web ou como checklist auditavel de classes de risco.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Cobertura OWASP Top 10 (2021)

> Uso autorizado apenas. Confirme escopo/RoE (anubis.guard). Esta skill garante
> amplitude: cada categoria vira uma entrada de cobertura, coberta ou justificada.

## Quando usar
Durante a exploracao de um app web, para assegurar que as dez categorias foram
consideradas. Combina com `web-app-penetration-testing` (fluxo) e com as skills
de classe para o detalhe de cada tecnica.

## Pre-requisitos / escopo
- Superficie ja mapeada (rotas, parametros, papeis) pela fase de recon.
- Credenciais por papel quando o app tiver autenticacao.
- Sandbox e proxy de evidencia ativos.

## Procedimento
Para cada categoria, levante hipoteses, teste e marque a cobertura no grafo
(coberta, nao aplicavel ou bloqueada), sempre provando o que confirmar.

1. **A01 Controle de acesso quebrado.** IDOR, BFLA, travessia de caminho,
   cruzamento de tenant, metodo HTTP forcado.
2. **A02 Falhas criptograficas.** Dados sensiveis em claro, TLS fraco, segredos
   em repouso, tokens previsiveis.
3. **A03 Injecao.** SQL/NoSQL, comando, LDAP, SSTI, XSS como injecao no cliente.
4. **A04 Design inseguro.** Fluxos de negocio sem limite, falta de limite de
   taxa, recuperacao de conta fraca por projeto, nao por bug pontual.
5. **A05 Ma configuracao de seguranca.** Headers ausentes, paineis expostos,
   mensagens de erro verbosas, defaults, diretorios abertos.
6. **A06 Componentes vulneraveis e desatualizados.** Bibliotecas e servicos com
   CVE conhecida; confirme versao e caminho de alcance antes de reportar.
7. **A07 Falhas de identificacao e autenticacao.** Forca bruta sem limite,
   credenciais fracas, sessao mal gerida, MFA contornavel.
8. **A08 Falhas de integridade de software e dados.** Deserializacao insegura,
   atualizacao sem verificacao de assinatura, dependencia de fonte nao confiavel.
9. **A09 Falhas de logging e monitoramento.** Acoes sensiveis sem trilha; util
   como contexto de impacto, confirme por observacao do comportamento.
10. **A10 SSRF.** Parametros que buscam URLs; teste alcance a servicos internos e
    a metadados de nuvem dentro do escopo.

## Scripts de referencia
- Sinal amplo: `nuclei` com templates por categoria.
- Classe especifica: `sqlmap`, `dalfox`, scanners de header, `trivy` (A06).
- Replay e mutacao: `mitmproxy`.

## Evidencia a capturar
Por finding: requisicao/resposta verbatim, passos de reproducao, categoria OWASP
e, quando houver, PoC. Por categoria: a entrada de cobertura com o resultado.

## Saida esperada
Findings verificados classificados por categoria OWASP com severidade, CVSS e
evidencia, mais um mapa de cobertura das dez categorias (coberta, nao aplicavel
ou bloqueada com justificativa).
