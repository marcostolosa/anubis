---
name: ssrf
description: Server-Side Request Forgery - metadata de cloud, descoberta de servico interno, abuso de protocolo (gopher/dict/file) e cadeias ate credencial, movimento lateral e RCE, partindo de confirmacao OAST discreta
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# SSRF

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, voce para.

## Quando usar
Em toda funcionalidade que faz o servidor buscar conteudo remoto em nome do usuario: proxy, previewer de link, importador, testador de webhook, gerador de PDF a partir de URL, resolver de GraphQL federado, validador de SSO, fetcher de avatar, conversor de documento. A tese e simples: se eu consigo convencer o servidor a bater em uma rede que eu, atacante, nao alcanco de fora, um unico fetch controlado vira credencial de cloud, mapa da rede interna e, com frequencia, execucao de comando. SSRF e a chave que abre o perimetro de dentro para fora.

Olhe tambem para os lugares onde a URL e indireta: o campo nem sempre se chama `url`. Open Graph unfurl, render de imagem/PDF, analytics server-side que segue o `Referer`, cliente de git/npm/pip que resolve um repo, e qualquer coisa que aceite um endereco de webhook contam como superficie.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando.
- Sandbox ativo e proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- Coletor OAST proprio no ar antes de disparar qualquer payload cego (interactsh
  self-hosted de preferencia, para o IP de origem ser confiavel e o dado ficar com voce).

## Procedimento
Primeira coisa: confirmar que existe egress de fato saindo do servidor, de preferencia por OAST, antes de sonhar com metadata. So depois de ter certeza de que o backend bate para fora e que eu itero em endereco interno e protocolo. A escalada costuma ser rapida e vale conhecer a arvore de decisao: metadata de cloud entrega token; protocolo cru (gopher) entrega Redis/FastCGI/SMTP; dai se chega a file write, cron malicioso ou RCE. Pare no impacto duravel minimo necessario para provar (token de vida curta, leitura interna inofensiva), nunca escale alem do RoE.

Sequencia que eu rodo: (1) marco o parametro com um dominio OAST unico e confirmo o hit (DNS e HTTP separados contam historias diferentes); (2) se bateu, testo loopback e RFC1918 por resposta/timing; (3) ataco metadata da cloud certa; (4) se o fetcher aceita esquema alternativo, pivoto para gopher/dict/file; (5) se tem allowlist, ataco a divergencia de parser e redirect; (6) encadeio ate credencial ou servico interno.

### Superficie

Fetchers HTTP/HTTPS de saida; protocolos nao-HTTP via handler de URL (gopher, dict, file, ftp, smb, ldap); saltos servico-a-servico por gateway e sidecar; endpoints de metadata de cloud e control plane. Parametros diretos: `url=`, `link=`, `fetch=`, `src=`, `webhook=`, `avatar=`, `image=`, `callback=`, `dest=`, `proxy=`, `feed=`. Fontes indiretas: preview de Open Graph, render de PDF/imagem (wkhtmltopdf, Chrome headless, ImageMagick/libvips com delegate), analytics server-side por `Referer`, verificador de webhook, fetcher de ICS, gerenciador de repo/pacote (git, npm, pip), parser de XML com entidade externa (XXE que vira SSRF), e validador de SSO/OIDC que busca `jwks_uri`/metadata. Serviços que traduzem protocolo entram todos nessa conta.

### Alvos de alto valor

**AWS.** IMDSv1: `http://169.254.169.254/latest/meta-data/` navegando ate `/iam/security-credentials/{role}` e `/latest/user-data` (costuma ter secret/script de boot). IMDSv2 exige token: `PUT /latest/api/token` com header `X-aws-ec2-metadata-token-ttl-seconds: 21600`, depois manda `X-aws-ec2-metadata-token` nos GETs. Se o sink nao deixa definir metodo nem header, procure um intermediario que defina, ou um redirect que o fetcher siga para o endpoint de token. ECS/EKS: `http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` entrega credencial da task role. Com a credencial em maos, valide com `aws sts get-caller-identity` no sandbox e pare: nao saia enumerando a conta inteira sem necessidade.

**GCP.** `http://metadata.google.internal/computeMetadata/v1/` com header obrigatorio `Metadata-Flavor: Google`; alvo `/instance/service-accounts/default/token` (token OAuth) e `/instance/attributes/` (startup-script, ssh keys). A exigencia do header customizado e justamente o que mata SSRF simples; so funciona se o sink deixar setar header ou se houver gopher/CRLF.

**Azure.** `http://169.254.169.254/metadata/instance?api-version=2021-02-01` com header `Metadata: true`; MSI OAuth em `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/`.

**Kubernetes.** Kubelet em 10250 (autenticado, mas as vezes aberto) e 10255 (read-only, obsoleto porem presente); sonde `/pods`, `/metrics`, `/stats`, e exec/attach quando der. API server em `https://kubernetes.default.svc/`: SSRF que propaga header/cookie pode reusar o token de service account montado no pod (`/var/run/secrets/kubernetes.io/serviceaccount/token`, via `file://` se o fetcher aceitar). Tente os nomes DNS de cluster: `svc.cluster.local`, `kube-dns.kube-system.svc`, `metrics-server.kube-system.svc`.

**Servicos internos.** Docker API `http://localhost:2375/v1.24/containers/json` (sem TLS vira RCE direto: criar container com bind do host). Redis/Memcached por `dict://localhost:11211/stat` ou payload gopher na 6379. Elasticsearch `http://localhost:9200/_cat/indices` e `/_search`. Consul/etcd (`:8500`, `:2379`) com KV e service registry. UIs admin sem auth: RabbitMQ, Kafka REST, Flower, Jenkins, Spring Boot Actuator (`/actuator/env`, `/actuator/heapdump`). FastCGI/PHP-FPM por `gopher://localhost:9000/`.

### Classes de bug

**Abuso de protocolo.** Gopher fala protocolo de texto cru (Redis, SMTP, HTTP, FastCGI) e deixa montar payload multi-linha: agendar cron via Redis (`SET`/`CONFIG SET dir`/`CONFIG SET dbfilename`/`SAVE` escrevendo em `/var/spool/cron`), construir request FastCGI que executa PHP, ou mandar email por SMTP interno. Monte os payloads gopher com Gopherus para nao errar o CRLF. `file:///etc/passwd` e `file:///proc/self/environ` (vaza env, inclui secrets e token de service account) quando a lib aceita handler de arquivo; `jar:`, `netdoc:`, `smb://` (captura de NetNTLM no Windows), `php://`, `expect://` onde estiverem habilitados.

**Variante de endereco.** Loopback em varias formas (`127.0.0.1`, `127.1`, `127.0.0.0/8` inteiro, `2130706433` decimal, `0x7f000001` hex, `0177.0.0.1` octal, `::1`, `[::ffff:127.0.0.1]`, `0.0.0.0`), ranges RFC1918/link-local, e formas IPv6 mapeadas ou de notacao mista. Dominios que resolvem para loopback (`localtest.me`, `*.localhost`) ajudam quando o filtro so olha a string.

**Confusao de URL.** Userinfo e fragmento (`http://internal@attacker/`, `http://attacker#@internal/`, `http://expected.com@169.254.169.254/`), forma sem esquema que o servidor completa (`//169.254.169.254/`), ponto final no host, caixa mista, e enterprise de WHATWG vs parser legado que discordam sobre onde termina o host.

**Redirect.** Allowlist aplicada so antes do redirect: a URL inicial passa o filtro, o 302 que eu controlo aponta para o host interno e o fetcher segue. Teste multi-hop e troca de protocolo no redirect (HTTP que redireciona para `gopher://` ou `file://`, quando o cliente permite). Hospede o redirector em infra propria.

**DNS rebinding.** A primeira resolucao devolve um IP publico allowlistado (passa a validacao), a segunda, dentro da janela da request, devolve `169.254.169.254` ou loopback (TTL curto, ex: 0 ou 1s). Use um servico de rebinding proprio ou `rbndr`. Funciona quando ha gap de tempo entre validar e conectar (TOCTOU de DNS).

**Header e metodo (CRLF).** Se o sink reflete input na request line ou permite injecao de CRLF, da para adicionar o header que IMDSv2/GCP/Azure exigem, ou smugglar uma request inteira. Procure `%0d%0a` sobrevivendo no caminho ate o socket.

### Bypass

Encoding de endereco (decimal, hex, octal, IPv6 mapeado e notacao mista), diferenca entre o parser do verificador de allowlist e o do fetcher real (esquema, host, porta, path divergem), DNS rebinding com TTL curto, e cadeia de redirect controlando tanto o host inicial allowlistado quanto o proximo salto. Regra geral: o bug mora na distancia entre como o validador le a URL e como o cliente HTTP a navega. Encontre essa distancia.

### SSRF cego (blind)

Use OAST para confirmar egress: `interactsh-client` (self-hosted de preferencia) entrega um dominio unico por sessao; embuta no parametro de URL e observe o hit. Separe sempre DNS de HTTP: hit so de DNS significa que o backend resolve o nome mas nao conecta (filtro de egress na camada de conexao), hit de HTTP prova fetch completo. Cada payload com dominio novo para correlacionar quem disparou o que. Sem callback possivel, deduza alcancabilidade por sinal lateral: timing (porta aberta responde diferente de fechada vs filtrada), tamanho de resposta, erro de TLS especifico, diff de ETag/status. Mapeie portas internas por busca de timeout com connect/read curtos, que geram diff mais limpo que esperar o timeout cheio.

### Encadeamento

- SSRF ate credencial de metadata ate API de cloud (listar bucket, ler secret no Secrets Manager/Parameter Store, assumir role).
- SSRF ate Redis/FastCGI/Docker ate file write ou comando ate shell.
- SSRF ate kubelet/API server ate list/logs/exec de pod ate descoberta de token de service account ate movimento lateral no cluster.
- SSRF ate `file:///proc/self/environ` ou `/proc/self/cmdline` ate vazamento de secret em variavel de ambiente ate reuso em outro servico.

### Validacao

1. Request de saida iniciada pelo servidor, provada por interacao OAST (com IP de origem do backend, nao do seu browser) ou por diferenca observavel que so o servidor consegue produzir.
2. Acesso a recurso nao publico (metadata, admin interno, porta de servico) a partir do servico vulneravel.
3. Quando possivel e dentro do RoE, acesso a credencial de impacto minimo (token de vida curta validado com `get-caller-identity` ou equivalente) ou leitura interna inofensiva.
4. Reprodutibilidade documentada, com os parametros que controlam esquema/host/header/metodo e o comportamento exato de redirect.

### Falsos positivos

- Fetch que acontece so no cliente (browser), sem request do servidor.
- Allowlist estrita com DNS pinning (resolve uma vez, conecta no mesmo IP) e sem seguir redirect.
- Mock de SSRF devolvendo resposta enlatada sem egress real.
- Egress totalmente bloqueado, confirmado por erro uniforme em todos os alvos e protocolos (nao so em um).
- Callback OAST cujo IP de origem e a maquina do testador e nao o servidor: quem fez a request foi o browser, o backend nao saiu. Esse e o erro mais comum, sempre cheque o IP de origem.

### Impacto

Exposicao de credencial de cloud com acesso ao control plane/API, acesso a painel admin interno e data store nao publico, movimento lateral para Kubernetes, service mesh e CI/CD, e RCE via abuso de protocolo (FastCGI, Redis), daemon Docker exposto ou interface admin scriptavel.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy), incluindo o
  parametro controlado e, quando houver, o payload gopher/dict/file inteiro.
- PoC minimo executavel e os passos exatos de reproducao.
- Resultado observado que prova o impacto: log do coletor OAST com IP de origem do
  backend, resposta de metadata, credencial validada, ou leitura interna.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS,
classificacao OWASP, o tipo de SSRF (direto/cego, com/sem protocolo alternativo) e a
evidencia vinculada.
