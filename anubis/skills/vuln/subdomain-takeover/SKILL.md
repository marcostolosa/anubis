---
name: subdomain-takeover
description: Takeover de subdominio por DNS pendurado (CNAME/A/ALIAS/NS) e recurso de cloud nao reivindicado, com pontuacao de severidade ancorada em reivindicabilidade atual e impacto em origem confiavel
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Subdomain Takeover

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando um subdominio confiavel aponta, via DNS, para um recurso que nao existe mais ou nunca foi reivindicado. Reivindicando esse recurso, o atacante passa a servir conteudo a partir de uma origem confiavel - o que abre phishing, pivo por cookie e CORS, abuso de redirect OAuth e envenenamento de cache de CDN.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
O pipeline e: enumerar subdominio, resolver todos os tipos de registro, sondar HTTP/TLS, fazer fingerprint de provedor e - com autorizacao - tentar reivindicar o recurso ausente e provar controle. Severidade nao se ancora numa pagina de erro com marca de provedor, e sim na reivindicabilidade real somada ao impacto na origem confiavel.

### Superficie

CNAME/A/ALIAS pendurado para terceiro (hosting, storage, serverless, CDN); delegacao NS orfa (zona filha com nameserver abandonado/expirado); integracao SaaS desativada referenciada por CNAME; mapeamento de alternate domain em CDN sem verificacao de ownership; e endpoint de storage/hosting estatico (bucket S3/Blob/GCS, GitHub/GitLab Pages).

### Enumeracao

Monte o inventario de subdominios combinando Certificate Transparency (crt.sh), DNS passivo, listas internas e saida de IaC/terraform. Faca varredura com resolvers que suportem IPv4/IPv6 e acompanhe NXDOMAIN vs SERVFAIL vs 4xx/5xx com marca de provedor. Colapse as cadeias de CNAME num grafo para achar os endpoints externos.

Indicadores no DNS: alvo de CNAME terminando em dominio de provedor (`github.io`, `amazonaws.com`, `cloudfront.net`, `azurewebsites.net`, `blob.core.windows.net`, `fastly.net`, `vercel.app`, `netlify.app`, `herokudns.com`, `trafficmanager.net`, `azureedge.net`, `akamaized.net`); NS orfa; MX para provedor desativado; e artefato TXT de verificacao (`asuid`, `_dnsauth`, `_github-pages-challenge`) sugerindo binding externo anterior.

Fingerprint HTTP de recurso nao reivindicado (exemplos): GitHub Pages "There isn't a GitHub Pages site here."; Fastly "Fastly error: unknown domain"; Heroku "No such app"; S3 "NoSuchBucket"; CloudFront 403/400 com "The request could not be satisfied"; Shopify "Sorry, this shop is currently unavailable". Pista de TLS: CN/SAN do certificado referenciando o host default do provedor e nao o subdominio custom.

### Como reivindicar

- **Terceiro:** crie o recurso com o nome exato exigido - bucket S3 com o nome do host (endpoint de website), repo/site de Pages com dominio custom, app serverless casando o hostname.
- **Alternate domain de CDN:** adicione o subdominio da vitima como alternate domain na sua distribuicao quando o provedor nao impoe checagem de ownership; suba um certificado ou use emissao gerenciada.
- **Delegacao NS:** se a zona filha e delegada a nameserver de dominio expirado, registre o dominio, hospede NS autoritativo e publique registros para controlar todos os hosts da subzona.
- **Email:** MX apontando para provedor desativado pode permitir receber email daquele subdominio.

### Tecnicas avancadas

Canais de cache e edge: diferencial 404/421 vs 403 revela alt name parcialmente configurado; uma vez tomado, explore cache key para persistir resposta maliciosa. CT e TLS: monitore logs de CT por emissao inesperada e, para PoC dentro do escopo, emita certificado DV e referencie a entrada de CT. Cadeia de confianca: se o subdominio esta na allowlist de redirect OAuth ou em CSP/script-src, o takeover escala para account takeover ou injecao de script. Lacuna de verificacao: procure provedor que aceita binding antes da verificacao TXT, e janela de corrida reivindicando o nome logo apos a exclusao pela vitima. Wildcard: CNAME wildcard para provedor pode expor subdominios sem limite, e origem de fallback em CDN multi-origem pode responder dominio desconhecido.

### Pontuacao de severidade

- Pontue por reivindicabilidade atual mais impacto em origem confiavel, nao por pagina de erro com marca.
- Ao avaliar, use `web_search` (se disponivel) para o provedor/produto exato e confirme se ele hoje impoe prevencao (verificacao TXT/custom-domain, hostname reservado); sem busca, nao trate a ausencia como evidencia de que o provedor impede a reivindicacao.
- Se voce confirmou positivamente que o provedor hoje impede reivindicacao por terceiro e nao consegue burlar o controle, rebaixe para severidade baixa; controle nao confirmado nao e motivo para rebaixar.
- Reserve alta/critica para quando voce reivindica o recurso (ou prova forte reivindicabilidade) e mostra impacto relevante: abuso de redirect OAuth, escopo de cookie, confianca em CSP, recebimento de email ou controle de delegacao NS. Takeover de Elastic Beanstalk, por exemplo, segue geralmente legitimo.

### Validacao

1. Antes: registre a cadeia DNS, a resposta HTTP (status/tamanho/fingerprint) e os detalhes de TLS.
2. Apos reivindicar: sirva conteudo unico e verifique por HTTPS no subdominio alvo.
3. Opcional: emita certificado DV (escopo legal) e referencie a entrada de CT como evidencia.
4. Demonstre a cadeia de impacto (confianca em CSP/script-src, aceitacao de redirect OAuth, escopo de Domain em cookie).

### Falsos positivos

- Pagina de "Unknown domain" nao reivindicavel por causa de checagem TXT/ownership aplicada.
- Pagina default com marca de provedor para recurso valido e proprio (nao e takeover).
- Soft 404 da sua propria infra ou de vhost catch-all.

### Impacto

Injecao de conteudo sob subdominio confiavel (phishing, malware, dano a marca), pivo por cookie e CORS quando o pai usa cookie com escopo Domain ou aceita origem de subdominio, abuso de OAuth/SSO via redirect URI na allowlist, e manipulacao da entrega de email para o subdominio.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
