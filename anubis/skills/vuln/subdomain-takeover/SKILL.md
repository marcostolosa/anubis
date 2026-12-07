---
name: subdomain-takeover
description: Takeover de subdomínio por DNS pendurado (CNAME/A/ALIAS/NS) e recurso de cloud não reivindicado, com pontuação de severidade ancorada em reivindicabilidade atual e impacto em origem confiável
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Subdomain Takeover

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Use quando um subdomínio confiável aponta, via DNS, para um recurso que não existe mais ou nunca foi reivindicado: o registro ficou pendurado quando o recurso foi desprovisionado, mas ninguém limpou o DNS. Reivindicando esse recurso, o atacante passa a servir conteúdo a partir de uma origem confiável do alvo, e é essa confiança herdada que dá valor ao bug: phishing crível sob o domínio da vítima, pivô por cookie de escopo Domain e por CORS, abuso de redirect OAuth na allowlist e envenenamento de cache de CDN. Subdomínio sozinho não vale nada; subdomínio que o pai confia vale alto.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando. Takeover reivindica recurso em provedor de terceiro: confirme que o RoE cobre essa reivindicação, não só a sondagem.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).
- Conta própria no provedor alvo (AWS, GitHub, Vercel, etc.) para reivindicar, e teto de gasto quando a reivindicação custa (bucket, distribuição de CDN, domínio).

## Procedimento
O pipeline é: enumerar subdomínio -> resolver todos os tipos de registro -> sondar HTTP/TLS -> fazer fingerprint de provedor -> e, com autorização, tentar reivindicar o recurso ausente e provar controle. A severidade *nunca* se ancora numa página de erro com marca de provedor, e sim na reivindicabilidade real somada ao impacto na origem confiável. "Fastly error: unknown domain" não é achado; é uma pista de que talvez haja achado.

### Superfície

- CNAME/A/ALIAS pendurado para terceiro (hosting, storage, serverless, CDN).
- Delegação NS órfã (zona filha com nameserver abandonado ou de domínio expirado), o prêmio máximo: controla toda a subzona.
- Integração SaaS desativada ainda referenciada por CNAME (Zendesk, Shopify, Heroku, Tumblr, etc.).
- Mapeamento de alternate domain em CDN sem verificação de ownership.
- Endpoint de storage/hosting estático não reivindicado (bucket S3/Blob/GCS, GitHub/GitLab Pages).

### Enumeração

Monte o inventário de subdomínios combinando fontes passivas e ativas:

- Certificate Transparency (`crt.sh`, `censys`, `certspotter`), DNS passivo, listas internas e saída de IaC/terraform (o terraform costuma revelar recurso que foi destruído sem limpar o DNS).
- Brute force de nome com wordlist e resolução em massa.

```bash
# CT + passivo, consolidando nomes únicos
curl -s "https://crt.sh/?q=%25.alvo.com&output=json" | jq -r '.[].name_value' | sort -u
subfinder -d alvo.com -all -silent | sort -u > subs.txt

# Resolver em massa, acompanhando CNAME e status
dnsx -l subs.txt -cname -resp -a -aaaa -silent

# Fingerprint automatizado (ponto de partida, nunca prova final)
subzy run --targets subs.txt
nuclei -l subs.txt -t http/takeovers/
```

Faça a varredura com resolver que suporta IPv4 e IPv6, e acompanhe a diferença entre NXDOMAIN, SERVFAIL e 4xx/5xx com marca de provedor, cada um aponta para uma causa raiz diferente (zona inexistente vs delegação quebrada vs recurso desprovisionado). Colapse as cadeias de CNAME num grafo para achar o endpoint externo de verdade, o CNAME pode apontar para outro CNAME antes de chegar ao provedor.

**Indicadores no DNS:**
- Alvo de CNAME terminando em domínio de provedor: `github.io`, `amazonaws.com`, `s3.amazonaws.com`, `cloudfront.net`, `azurewebsites.net`, `blob.core.windows.net`, `cloudapp.net`, `fastly.net`, `vercel.app`, `netlify.app`, `herokudns.com`, `herokuapp.com`, `trafficmanager.net`, `azureedge.net`, `akamaized.net`, `ghost.io`, `wpengine.com`, `pantheonsite.io`, `readthedocs.io`.
- NS órfã (delegação para nameserver que não responde ou de domínio expirado).
- MX para provedor de email desativado.
- Artefato TXT de verificação (`asuid`, `_dnsauth`, `_github-pages-challenge`, `_acme-challenge` órfão) sugerindo binding externo anterior que foi desfeito pela metade.

**Fingerprint HTTP de recurso não reivindicado (exemplos):**
- GitHub Pages: "There isn't a GitHub Pages site here."
- Fastly: "Fastly error: unknown domain"
- Heroku: "No such app"
- S3: "NoSuchBucket"
- CloudFront: 403/400 com "The request could not be satisfied"
- Shopify: "Sorry, this shop is currently unavailable"
- Azure: "404 Web Site not found"

Pista de TLS: CN/SAN do certificado referenciando o host default do provedor em vez do subdomínio custom, sinal de que o binding custom foi removido mas o DNS ficou.

### Como reivindicar

- **Terceiro:** crie o recurso com o nome *exato* exigido. Bucket S3 com o nome do host (no endpoint de website, não só no nome do bucket), repo/site de Pages com o domínio custom configurado, app serverless casando o hostname, conta SaaS com o custom domain reapontado.
- **Alternate domain de CDN:** adicione o subdomínio da vítima como alternate domain (CNAME/alias) na sua própria distribuição quando o provedor não impõe checagem de ownership; suba um certificado ou use emissão gerenciada.
- **Delegação NS:** se a zona filha é delegada a nameserver de domínio expirado, registre o domínio, hospede NS autoritativo e publique registros para controlar *todos* os hosts da subzona de uma vez. Maior raio de impacto do takeover.
- **Email:** MX apontando para provedor desativado pode permitir registrar aquele espaço e receber email destinado àquele subdomínio.

### Técnicas avançadas

- **Canais de cache e edge:** o diferencial 404 vs 421 vs 403 revela alt name parcialmente configurado (o 421 "Misdirected Request" costuma denunciar certificado/SNI casando sem backend). Uma vez tomado, explore a cache key para persistir resposta maliciosa na edge e atingir usuários mesmo depois de o DNS ser corrigido.
- **CT e TLS:** monitore logs de CT por emissão inesperada de certificado para o host (sinal de que alguém, você ou outro, já reivindicou). Para PoC dentro do escopo, emita um certificado DV e referencie a entrada de CT como prova verificável de controle.
- **Cadeia de confiança:** se o subdomínio está na allowlist de redirect OAuth, em `script-src`/`connect-src` da CSP do pai, ou no escopo de um cookie Domain, o takeover escala de "conteúdo sob subdomínio" para account takeover ou injeção de script no pai. Mapeie essas relações antes de pontuar.
- **Lacuna de verificação (race):** procure provedor que aceita o binding *antes* de validar o TXT, e a janela de corrida de reivindicar o nome logo após a exclusão pela vítima (monitore o DNS da vítima e reivindique no instante em que o recurso é destruído).
- **Wildcard:** CNAME wildcard (`*.alvo.com`) para provedor pode expor subdomínios sem limite; e origem de fallback em CDN multi-origem pode responder por domínio desconhecido, ampliando a superfície.

### Pontuação de severidade

- Pontue por reivindicabilidade atual mais impacto em origem confiável, nunca por página de erro com marca.
- Ao avaliar, use `web_search` (se disponível) para o provedor/produto *exato* e confirme se ele hoje impõe prevenção (verificação TXT/custom-domain, hostname reservado, ownership challenge). Sem busca, não trate a ausência de informação como evidência de que o provedor impede a reivindicação, muitos provedores só adicionaram a proteção recentemente e a doc antiga engana.
- Se você confirmou *positivamente* que o provedor hoje impede reivindicação por terceiro e não consegue burlar o controle, rebaixe para severidade baixa. Controle apenas não confirmado não é motivo para rebaixar, na dúvida, mantenha a severidade.
- Reserve alta/crítica para quando você reivindica o recurso (ou prova forte reivindicabilidade) e mostra impacto relevante: abuso de redirect OAuth, escopo de cookie, confiança em CSP, recebimento de email ou controle de delegação NS. Takeover de alguns serviços, como Elastic Beanstalk, segue geralmente legítimo/reivindicável mesmo hoje; outros (Heroku, GitHub Pages) fecharam a maioria das janelas, verifique caso a caso em vez de confiar em lista velha.

### Validação

1. **Antes:** registre a cadeia DNS completa (dig com todos os tipos), a resposta HTTP (status, tamanho, fingerprint de corpo) e os detalhes de TLS (CN/SAN do certificado servido).
2. **Após reivindicar:** sirva conteúdo único e identificável (ex.: um nonce no path `/<nonce>.txt`) e verifique por HTTPS no subdomínio alvo, prove que o *subdomínio da vítima* entrega o seu conteúdo, não só que o seu recurso existe.
3. **Opcional:** emita certificado DV (dentro do escopo legal) e referencie a entrada de CT como evidência externa e datada de controle.
4. **Demonstre a cadeia de impacto:** confiança em CSP/`script-src`, aceitação de redirect OAuth, escopo de Domain em cookie, recebimento de email. É essa demonstração que leva o achado de médio para alto.

### Falsos positivos

- Página de "Unknown domain" não reivindicável por causa de checagem TXT/ownership aplicada pelo provedor hoje.
- Página default com marca de provedor para recurso *válido e próprio* do alvo (está provisionado, só mostra placeholder), não é takeover.
- Soft 404 da própria infra do alvo ou de vhost catch-all que responde qualquer nome.
- Fingerprint de ferramenta automatizada (subzy/nuclei) sem reivindicação confirmada, a assinatura casa mas o provedor bloqueia o claim.

### Impacto

- Injeção de conteúdo sob subdomínio confiável: phishing crível, distribuição de malware, dano à marca.
- Pivô por cookie e CORS quando o pai usa cookie com escopo Domain ou aceita origem de subdomínio como confiável.
- Abuso de OAuth/SSO via redirect URI na allowlist que inclui o subdomínio tomado, caminho direto para account takeover.
- Manipulação da entrega de email para o subdomínio (recebimento de mensagens, reset de senha, verificação).
- Controle de toda a subzona no caso de delegação NS.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy), antes e depois da reivindicação,
- PoC mínimo executável e os passos exatos de reprodução, incluindo a cadeia DNS e o conteúdo único servido,
- Resultado observado que prova o impacto (conteúdo próprio servido pelo subdomínio da vítima por HTTPS, entrada de CT, cadeia de confiança OAuth/CSP/cookie demonstrada).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
