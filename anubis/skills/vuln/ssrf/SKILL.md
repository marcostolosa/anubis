---
name: ssrf
description: Server-Side Request Forgery - acesso a metadata de cloud, descoberta de servico interno, abuso de protocolo e cadeias ate credencial, movimento lateral e RCE - partindo de confirmacao OAST discreta
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# SSRF

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em toda funcionalidade que busca conteudo remoto em nome do usuario: proxy, previewer, importer, testador de webhook, gerador de PDF, resolver GraphQL. Se o servidor pode ser convencido a alcancar uma rede que o atacante nao alcanca, um unico fetch vira creds, descoberta interna e, as vezes, execucao de comando.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Comece confirmando que existe egress saindo do servidor, de preferencia por OAST, e so depois itere em endereco interno e protocolo. A escalada e rapida: metadata de cloud entrega token, protocolo cru (gopher) entrega Redis/FastCGI, e dai se chega a file write ou RCE. Pare em impacto duravel minimo (token de vida curta, leitura interna inofensiva).

### Superficie

Fetchers HTTP/HTTPS de saida; protocolos nao-HTTP via handler de URL (gopher, dict, file, ftp, smb); saltos servico-a-servico por gateway e sidecar; e endpoints de metadata de cloud e control plane. Parametros diretos: `url=`, `link=`, `fetch=`, `src=`, `webhook=`, `avatar=`, `image=`. Fontes indiretas: preview de Open Graph, render de PDF/imagem, analytics server-side por Referer, verificador de webhook, fetcher de ICS, gerenciador de repo/pacote (git, npm, pip). Servicos que traduzem protocolo (wkhtmltopdf, Chrome headless, parser de documento, validador de SSO) tambem contam.

### Alvos de alto valor

**AWS.** IMDSv1: `http://169.254.169.254/latest/meta-data/` ate `/iam/security-credentials/{role}` e `/user-data`. IMDSv2 exige token por `PUT /latest/api/token` com header `X-aws-ec2-metadata-token-ttl-seconds`, depois `X-aws-ec2-metadata-token` nos GETs - se o sink nao define header nem metodo, procure intermediario que defina. ECS/EKS: `http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`.

**GCP.** `http://metadata.google.internal/computeMetadata/v1/` com header `Metadata-Flavor: Google`; alvo `/instance/service-accounts/default/token`.

**Azure.** `http://169.254.169.254/metadata/instance?api-version=2021-02-01` com `Metadata: true`; MSI OAuth em `/metadata/identity/oauth2/token`.

**Kubernetes.** Kubelet em 10250 (autenticado) e 10255 (read-only, obsoleto); sonde `/pods`, `/metrics`, exec/attach. API server em `https://kubernetes.default.svc/` (SSRF que propaga header/cookie pode reusar o token de service account). Tente nomes DNS de cluster (`svc.cluster.local`, kube-dns, metrics-server).

**Servicos internos.** Docker API `http://localhost:2375/v1.24/containers/json`; Redis/Memcached por `dict://localhost:11211/stat` ou payload gopher na 6379; Elasticsearch `http://localhost:9200/_cat/indices`; UIs admin (RabbitMQ, Kafka REST, Flower, Jenkins); FastCGI/PHP-FPM por `gopher://localhost:9000/`.

### Classes de bug

**Protocolo.** Gopher fala protocolo de texto cru (Redis/SMTP/HTTP/FCGI) e permite montar payload multi-linha, agendar cron via Redis ou construir request FastCGI. `file:///etc/passwd` e `file:///proc/self/environ` quando a biblioteca aceita handler de arquivo; `jar:`, `netdoc:`, `smb://`, `php://`, `expect://` onde habilitados.

**Variante de endereco.** Loopback em varias formas (`127.0.0.1`, `127.1`, `2130706433`, `0x7f000001`, `::1`, `[::ffff:127.0.0.1]`), ranges RFC1918/link-local e formas IPv6 mapeadas ou de notacao mista.

**Confusao de URL.** Userinfo e fragmento (`http://internal@attacker/`, `http://attacker#@internal/`), forma sem esquema que o servidor completa (`//169.254.169.254/`), ponto final e caixa mista.

**Redirect.** Allowlist aplicada so antes do redirect: a URL passa o filtro, o 302 do atacante aponta para host interno. Teste multi-hop e troca de protocolo via cliente customizado.

**Header e metodo.** Se o sink reflete ou permite injecao de CRLF na request line, IMDSv2/GCP/Azure ficam alcancaveis.

### Bypass

Encoding de endereco (decimal, hex, octal), variantes IPv6 e mapeadas, diferenca entre o parser do verificador de allowlist e o do fetcher real (esquema, host, porta, path), DNS rebinding (primeira resolucao devolve IP permitido, segunda o alvo interno, com TTL curto) e cadeia de redirect controlando o host inicial allowlistado e o proximo salto.

### SSRF cego

Use OAST para confirmar egress: `interactsh-client -v` no sandbox entrega um dominio `*.oast.fun` unico; embute no parametro de URL e observe o hit DNS/HTTP no stdout. Cada invocacao gera dominio novo, entao reinicie entre payloads para correlacionar. Sem callback, deduza alcancabilidade por timing, tamanho de resposta, erro de TLS e diff de ETag, e mapeie portas por busca binaria em timeout (connect/read curtos geram diff mais limpo).

### Encadeamento

SSRF ate creds de metadata ate API de cloud (listar bucket, ler secret); SSRF ate Redis/FCGI/Docker ate file write/comando ate shell; SSRF ate kubelet/API ate list/logs de pod ate descoberta de token ate movimento lateral.

### Validacao

1. Request de saida iniciada pelo servidor provada (interacao OAST ou diferenca so-interna).
2. Acesso a recurso nao publico (metadata, admin interno, porta de servico) a partir do servico vulneravel.
3. Quando possivel, acesso a credencial de impacto minimo (token de vida curta) ou leitura interna inofensiva.
4. Reprodutibilidade e os parametros que controlam esquema/host/header/metodo e o comportamento de redirect documentados.

### Falsos positivos

- Fetch so client-side, sem request do servidor.
- Allowlist estrita com DNS pinning e sem seguir redirect.
- Mock de SSRF devolvendo resposta enlatada sem egress real.
- Egress bloqueado, confirmado por erro uniforme em todos os alvos e protocolos.
- Callback OAST cujo IP de origem e a maquina do testador, nao o servidor: quem fez a request foi o browser, nao o backend.

### Impacto

Exposicao de credencial de cloud com acesso ao control plane/API, acesso a painel admin interno e data store nao publico, movimento lateral para Kubernetes, service mesh e CI/CD, e RCE via abuso de protocolo (FCGI, Redis), daemon Docker ou interface admin scriptavel.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
