---
name: ssrf
description: Teste de SSRF para acesso a metadata de cloud, descoberta de serviços internos e smuggling de protocolo
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/ssrf.md
---

# SSRF

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de SSRF para acesso a metadata de cloud, descoberta de serviços internos e smuggling de protocolo

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Server-Side Request Forgery permite que o servidor alcance redes e serviços que o atacante não alcança. Foque em endpoints de metadata de cloud, service meshes, Kubernetes e abuso de protocolo para converter um único fetch em credenciais, movimento lateral e, às vezes, RCE.

### Superfície de ataque

**Escopo**
- Fetchers HTTP/HTTPS de saída (proxies, previewers, importers, testadores de webhook)
- Protocolos não-HTTP via handlers de URL (wrappers gopher, dict, file, ftp, smb)
- Saltos serviço-a-serviço via gateways e sidecars (envoy/nginx)
- Endpoints de metadata de cloud e plataforma, instance services e control planes

**Params de URL diretos**
- `url=`, `link=`, `fetch=`, `src=`, `webhook=`, `avatar=`, `image=`

**Fontes indiretas**
- previews de Open Graph/link, renderers de PDF/imagem
- analytics server-side (trackers de Referer), jobs de import/export
- verificadores de webhook/callback

**Serviços que traduzem protocolo**
- PDF via wkhtmltopdf/Chrome headless, pipelines de imagem
- parsers de documento, validadores de SSO, expansores de arquivo

**Menos óbvios**
- resolvers GraphQL que fazem fetch por URL
- crawlers em background, gerenciadores de repositório/pacote (git, npm, pip)
- fetchers de calendário (ICS)

### Alvos de alto valor

#### AWS

- IMDSv1: `http://169.254.169.254/latest/meta-data/` → `/iam/security-credentials/{role}`, `/user-data`
- IMDSv2: exige token via PUT `/latest/api/token` com header `X-aws-ec2-metadata-token-ttl-seconds`, depois inclua `X-aws-ec2-metadata-token` nos GETs seguintes
- Se o sink não consegue definir headers ou métodos, busque intermediários que consigam
- credenciais de task ECS/EKS: `http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`

#### GCP

- Endpoint: `http://metadata.google.internal/computeMetadata/v1/`
- Header obrigatório: `Metadata-Flavor: Google`
- Alvo: `/instance/service-accounts/default/token`

#### Azure

- Endpoint: `http://169.254.169.254/metadata/instance?api-version=2021-02-01`
- Header obrigatório: `Metadata: true`
- MSI OAuth: `/metadata/identity/oauth2/token`

#### Kubernetes

- Kubelet: 10250 (autenticado) e 10255 (read-only, obsoleto)
- Sonde `/pods`, `/metrics`, endpoints de exec/attach
- API server: `https://kubernetes.default.svc/`
- A autorização geralmente exige token de service account; SSRF que propaga headers/cookies pode reutilizá-los
- Service discovery: tente nomes DNS de cluster (`svc.cluster.local`) e serviços default (kube-dns, metrics-server)

#### Serviços internos

- Docker API: `http://localhost:2375/v1.24/containers/json` (variantes sem TLS muitas vezes são só internas)
- Redis/Memcached: `dict://localhost:11211/stat`, payloads gopher para Redis na 6379
- Elasticsearch/OpenSearch: `http://localhost:9200/_cat/indices`
- brokers de mensagem/UIs admin: RabbitMQ, Kafka REST, Celery/Flower, APIs de crumb do Jenkins
- FastCGI/PHP-FPM: `gopher://localhost:9000/` (monte records para file write/exec quando a aplicação roteia para o FPM)

### Vulnerabilidades-chave

#### Exploração de protocolo

**Gopher**
- Fale protocolos de texto cru (Redis/SMTP/IMAP/HTTP/FCGI)
- Use para montar payloads multi-linha, agendar cron via Redis ou construir requests FastCGI

**File e wrappers**
- `file:///etc/passwd`, `file:///proc/self/environ` quando as bibliotecas permitem handlers de arquivo
- `jar:`, `netdoc:`, `smb://` e wrappers específicos de linguagem (`php://`, `expect://`) onde habilitados

#### Variantes de endereço

- Loopback: `127.0.0.1`, `127.1`, `2130706433`, `0x7f000001`, `::1`, `[::ffff:127.0.0.1]`
- RFC1918/link-local: 10/8, 172.16/12, 192.168/16, 169.254/16
- Teste formas mapeadas em IPv6 e de notação mista

#### Confusão de URL

- Userinfo e fragmentos: `http://internal@attacker/` ou `http://attacker#@internal/`
- Formas sem esquema/relativas que o servidor pode completar internamente: `//169.254.169.254/`
- Pontos finais e caixa mista: `internal.` vs `INTERNAL`, pontos Unicode parecidos

#### Abuso de redirect

- Allowlist aplicada só antes do redirect: 302 do atacante → host interno
- Teste multi-hop e trocas de protocolo (http→file/gopher via clientes customizados)

#### Controle de header e método

- Alguns sinks refletem ou permitem injeção de CRLF na request line/headers
- Se headers/métodos arbitrários são possíveis, IMDSv2, GCP e Azure se tornam alcançáveis

### Técnicas de bypass

**Encoding de endereço**
- Representações decimal, hex e octal de endereços IP
- variantes IPv6, IPv6 mapeado de IPv4, notação mista

**DNS rebinding**
- A primeira resolução devolve IP permitido, a segunda devolve o alvo interno
- Use registros DNS de TTL curto sob controle do atacante

**Diferenças de parser de URL**
- Parsing diferente entre o verificador de allowlist e o fetcher real
- Explore inconsistências no tratamento de esquema, host, porta e caminho

**Cadeias de redirect**
- A URL inicial passa a allowlist, o redirect aponta para host interno
- Downgrade/upgrade de protocolo via redirects

### SSRF cego

- Use OAST (DNS/HTTP) para confirmar egress. `interactsh-client -v` (rodando
  no sandbox) entrega um domínio `*.oast.fun` único; embuta esse domínio no
  parâmetro de URL e observe o stdout do interactsh para o hit DNS/HTTP de
  entrada. Cada invocação gera um domínio novo — reinicie entre payloads se
  precisar correlacionar hits a uma request específica.
- Deduza alcançabilidade interna a partir de timing, tamanho de resposta, erros de TLS e diferenças de ETag
- Monte um mapa de portas por busca binária em timeouts (timeouts curtos de connect/read geram diffs mais limpos)

### Encadeamento de ataques

- SSRF → creds de metadata → acesso à API de cloud (listar buckets, ler secrets)
- SSRF → Redis/FCGI/Docker → file write/execução de comando → shell
- SSRF → Kubelet/API → list/logs de pod → descoberta de token/secret → movimento lateral

### Metodologia de teste

1. **Identifique as superfícies** - toda URL/host/caminho influenciado pelo usuário em web/mobile/API e jobs em background
2. **Estabeleça o oráculo** - callbacks OAST DNS/HTTP discretos primeiro
3. **Endereçamento interno** - pivote para loopback, RFC1918, link-local, IPv6, hostnames
4. **Variações de protocolo** - teste gopher, file, dict onde houver suporte
5. **Diferenças de parser** - teste em frameworks, CDNs e bibliotecas de linguagem
6. **Comportamento de redirect** - single-hop, multi-hop, trocas de protocolo
7. **Controle de header/método** - você consegue influenciar headers de request ou o método HTTP?
8. **Alvos de alto valor** - metadata, kubelet, Redis, FastCGI, Docker, Vault, painéis admin internos

### Validação

1. Prove que houve uma request de saída iniciada pelo servidor (interação OAST ou diferenças de resposta só-internas)
2. Mostre acesso a recursos não públicos (metadata, admin interno, portas de serviço) a partir do serviço vulnerável
3. Quando possível, demonstre acesso a credencial de impacto mínimo (token de vida curta) ou uma leitura interna inofensiva
4. Confirme a reprodutibilidade e documente os parâmetros de request que controlam esquema/host/headers/método e o comportamento de redirect

### Falsos positivos

- Apenas fetches client-side (sem request do servidor)
- Allowlists estritas com DNS pinning e sem seguir redirect
- simuladores/mocks de SSRF devolvendo respostas enlatadas sem egress real
- egress bloqueado, confirmado por erros uniformes em todos os alvos e protocolos
- callbacks OAST em que o IP de origem é o da máquina do testador, não do servidor — quem fez a request foi o browser ou um fetch client-side, não o backend

### Impacto

- Exposição de credencial de cloud com acesso subsequente a control plane/API
- Acesso a painéis de controle internos e data stores não expostos publicamente
- Movimento lateral para Kubernetes, service meshes e CI/CD
- RCE via abuso de protocolo (FCGI, Redis), acesso ao daemon Docker ou interfaces admin scriptáveis

### Dicas de operador

1. Prefira callbacks OAST primeiro; depois itere em endereçamento interno e protocolos
2. Teste endereços IPv6 e de notação mista; filtros costumam ignorá-los
3. Observe diferenças de biblioteca/cliente (curl, Java HttpClient, Node, Go); o comportamento muda entre serviços e jobs
4. Redirect é alavanca: controle tanto o host inicial allowlistado quanto o próximo salto
5. Endpoints de metadata exigem headers/métodos; verifique se o seu sink consegue defini-los ou se intermediários os adicionam
6. Use payloads minúsculos e timeouts apertados para mapear portas com ruído mínimo
7. Quando as respostas são mascaradas, compare length/ETag/status e classes de erro TLS para inferir alcançabilidade
8. Encadeie rápido até impacto durável (tokens de vida curta, leituras internas inofensivas) e pare ali

### Resumo

Qualquer funcionalidade que busca conteúdo remoto em nome de um usuário é um túnel potencial para redes internas e control planes. Amarre esquema/host/porta/headers explicitamente ou espere que um atacante roteie por eles.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
