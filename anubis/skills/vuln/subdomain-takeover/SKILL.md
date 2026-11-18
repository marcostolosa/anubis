---
name: subdomain-takeover
description: Teste de subdomain takeover para registros DNS pendurados e recursos de cloud não reivindicados
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/subdomain_takeover.md
---

# Subdomain Takeover

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de subdomain takeover para registros DNS pendurados e recursos de cloud não reivindicados

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Subdomain takeover permite ao atacante servir conteúdo a partir de um subdomínio confiável, reivindicando recursos referenciados por DNS pendurado (CNAME/A/ALIAS/NS) ou configurações de provedor mal vinculadas. As consequências incluem phishing em uma origem confiável, pivô por cookie e CORS, abuso de redirect OAuth e envenenamento de cache de CDN.

### Superfície de ataque

- CNAME/A/ALIAS pendurado para serviços de terceiros (hosting, storage, serverless, CDN)
- Delegações NS órfãs (zonas filhas com nameservers abandonados/expirados)
- Integrações SaaS desativadas (suporte, docs, marketing, formulários) referenciadas via CNAME
- Mapeamentos de "alternate domain" em CDN (CloudFront/Fastly/Azure CDN) sem verificação de ownership
- Endpoints de storage e hosting estático (buckets S3/Blob/GCS, GitHub/GitLab Pages)

### Reconhecimento

#### Pipeline de enumeração

- Inventário de subdomínios: combine CT (APIs do crt.sh), fontes de DNS passivo, listas de ativos internas, saídas de IaC/terraform
- Varredura de resolvers: use resolvers com suporte a IPv4/IPv6; acompanhe NXDOMAIN vs SERVFAIL vs 4xx/5xx com marca do provedor
- Grafo de registros: monte um grafo de CNAME e colapse as cadeias para identificar endpoints externos

#### Indicadores de DNS

- Alvos de CNAME terminando em domínios de provedor: `github.io`, `amazonaws.com`, `cloudfront.net`, `azurewebsites.net`, `blob.core.windows.net`, `fastly.net`, `vercel.app`, `netlify.app`, `herokudns.com`, `trafficmanager.net`, `azureedge.net`, `akamaized.net`
- NS órfão: subzona delegada a nameservers de um domínio que expirou ou não hospeda mais servidores autoritativos
- MX para provedores de email terceirizados com domínios desativados
- Artefatos TXT/de verificação (`asuid`, `_dnsauth`, `_github-pages-challenge`) sugerindo bindings externos anteriores

#### Fingerprints HTTP

Mensagens de recurso não reivindicado específicas de cada serviço (exemplos):
- **GitHub Pages**: "There isn't a GitHub Pages site here."
- **Fastly**: "Fastly error: unknown domain"
- **Heroku**: "No such app" or "There's nothing here, yet."
- **S3 static site**: "NoSuchBucket" / "The specified bucket does not exist"
- **CloudFront**: 403/400 with "The request could not be satisfied"
- **Azure App Service**: default 404 for azurewebsites.net unless custom-domain verified
- **Shopify**: "Sorry, this shop is currently unavailable"

Pistas de TLS: CN/SAN do certificado referenciando o host default do provedor em vez do subdomínio customizado

### Vulnerabilidades-chave

#### Reivindicar recurso de terceiros

- Crie o recurso com o nome exato exigido:
  - Storage/hosting: bucket S3 "sub.example.com" (endpoint de website)
  - Hosting de Pages: crie o repo/site e adicione o domínio customizado
  - Serverless/app hosting: crie app/site que corresponda ao hostname alvo

#### Alternate domains de CDN

- Adicione o subdomínio da vítima como alternate domain na sua distribuição de CDN se o provedor não aplicar checagem de ownership do domínio
- Faça upload de um certificado TLS ou use a emissão de certificado gerenciado

#### Takeover de delegação NS

- Se uma zona filha é delegada a nameservers sob um domínio expirado, registre esse domínio e hospede NS autoritativo
- Publique registros para controlar todos os hosts sob a subzona delegada

#### Superfície de email

- Se o MX aponta para um provedor desativado, o takeover pode habilitar o recebimento de email para aquele subdomínio

### Técnicas avançadas

#### Canais cegos e de cache

- Comportamento de edge da CDN: diferenciais de 404/421 vs 403 revelam se um alt name está parcialmente configurado
- Envenenamento de cache: uma vez tomado, explore as cache keys para persistir respostas maliciosas

#### CT e TLS

- Use logs de CT para detectar emissão inesperada de certificado para seu subdomínio
- Para PoC, emita um certificado DV após o takeover (dentro do escopo) para produzir evidência verificável

#### OAuth e cadeias de confiança

- Se o subdomínio está na allowlist como redirect/callback de OAuth ou em CSP/script-src, o takeover escala para account takeover ou injeção de script

#### Lacunas de verificação

- Procure provedores que aceitam o binding de domínio antes da verificação TXT
- Janelas de corrida: reivindique nomes de recurso imediatamente após a exclusão pela vítima

#### Wildcards e fallbacks

- CNAMEs wildcard para provedores podem expor subdomínios sem limite
- Origens de fallback: CDNs configuradas com múltiplas origens podem expor respostas de domínio desconhecido

### Contextos especiais

#### Storage e estático

- Sites estáticos S3/GCS/Azure Blob: as restrições de nome de bucket determinam se um bucket pode corresponder ao hostname
- Endpoints de website vs de API diferem em reivindicabilidade e fingerprints

#### Serverless e hosting

- GitHub/GitLab Pages, Netlify, Vercel, Azure Static Web Apps: os fluxos de binding de domínio variam
- A maioria exige TXT hoje, mas projetos históricos podem não exigir

#### CDN e edge

- CloudFront/Fastly/Azure CDN/Akamai: a verificação de alternate domain difere
- Alguns produtos historicamente permitiam reivindicar alt-domain sem prova

#### Delegações DNS

- Delegações NS de zona filha têm precedência sobre registros do pai
- O controle do NS delegado dá controle total de todos os hosts abaixo daquele label

### Metodologia de teste

1. **Enumere subdomínios** - Agregue logs de CT, DNS passivo e inventário da organização
2. **Resolva o DNS** - Todos os tipos de RR: A/AAAA, CNAME, NS, MX, TXT; mantenha as cadeias de CNAME
3. **Probe HTTP/TLS** - Capture status, body, texto de erro, headers Server, SANs do certificado
4. **Faça fingerprint dos provedores** - Mapeie as assinaturas conhecidas de "recurso não reivindicado/ausente"
5. **Tente reivindicar** (com autorização) - Crie o recurso ausente com o nome exato exigido
6. **Valide o controle** - Sirva um payload mínimo e único; confirme por HTTPS

### Validação

1. Antes: registre a cadeia DNS, a resposta HTTP (status/tamanho do body/fingerprint) e os detalhes de TLS
2. Após reivindicar: sirva conteúdo único e verifique por HTTPS no subdomínio alvo
3. Opcional: emita um certificado DV (escopo legal) e referencie a entrada de CT como evidência
4. Demonstre cadeias de impacto (confiança em CSP/script-src, aceitação de redirect OAuth, escopo de Domain em cookie)

### Severidade

- Pontue a severidade com base na reivindicabilidade atual somada ao impacto em origem confiável, não apenas em uma página de erro com marca do provedor
- Ao avaliar a severidade, use `web_search` (se disponível) para o provedor/produto exato e confirme se ele hoje aplica prevenção de subdomain takeover, como verificação de ownership por TXT/custom-domain ou proteções de hostname reservado; se a busca não estiver disponível, não trate essa ausência como evidência de que o provedor impede a reivindicação
- Se você confirmou positivamente que o provedor hoje impede a reivindicação por terceiros e não consegue burlar esse controle, trate o achado como severidade baixa em vez de takeover confirmado - um controle de provedor não confirmado não é motivo para rebaixar
- Reserve severidade alta/crítica para casos onde você consegue reivindicar o recurso ou provar fortemente a reivindicabilidade, e mostrar impacto relevante como abuso de redirect OAuth, abuso de escopo de cookie, confiança em CSP, recebimento de email ou controle de delegação NS. Ex.: takeovers de Elastic Beanstalk ainda são geralmente legítimos.

### Falsos positivos

- Páginas de "Unknown domain" que não são reivindicáveis devido a checagens de TXT/ownership aplicadas
- Páginas default com marca do provedor para recursos válidos e próprios (não é takeover)
- Soft 404s da sua própria infraestrutura ou de vhosts catch-all

### Impacto

- Injeção de conteúdo sob subdomínio confiável: phishing, entrega de malware, dano à marca
- Pivô por cookie e CORS: se o site pai define cookies com escopo Domain ou permite origens de subdomínio
- Abuso de OAuth/SSO via redirect URIs na allowlist
- Manipulação da entrega de email para o subdomínio

### Dicas de campo

1. Monte um pipeline: enumerar (subfinder) → resolver (dig) → probe (httpx) → fingerprint (nuclei/custom) → verificar reivindicações
2. Mantenha um corpus de fingerprint atualizado; as mensagens dos provedores mudam com frequência
3. Prefira PoCs mínimos: página estática de "prova de ownership" e, onde permitido, emissão de certificado DV
4. Monitore CT em busca de certificados inesperados nos seus subdomínios
5. Elimine DNS pendurado primeiro nos fluxos de descomissionamento
6. Para delegações NS, trate qualquer domínio de nameserver expirado como crítico
7. Use CAA para limitar a emissão de certificados enquanto faz a triagem

### Resumo

Segurança de subdomínio é segurança de ciclo de vida: se o DNS aponta para alguma coisa, você precisa ser dono e verificar essa coisa em todo provedor e caminho de produto. Remova ou verifique - não existe meio-termo seguro.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
