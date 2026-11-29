---
name: httpx
description: Sintaxe de probing do ProjectDiscovery httpx, flags exatas de probe e padrões de saída seguros para automação.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do httpx

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe de probing do ProjectDiscovery httpx, flags exatas de probe e padrões de
saída seguros para automação.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
> BINARIO: use `httpx-toolkit` (ProjectDiscovery). O comando `httpx` e o cliente do python-httpx, com flags diferentes - NAO use `httpx` cru.

Docs oficiais:
- https://docs.projectdiscovery.io/opensource/httpx/usage
- https://docs.projectdiscovery.io/opensource/httpx/running
- https://github.com/projectdiscovery/httpx

Sintaxe canônica:
`httpx-toolkit [flags]`

Flags de alto sinal:
- `-u, -target <url>` alvo único
- `-l, -list <file>` lista de alvos
- `-nf, -no-fallback` sonda HTTP e HTTPS
- `-nfs, -no-fallback-scheme` não troca scheme automaticamente
- `-sc` status code
- `-title` título da página
- `-server, -web-server` header do servidor
- `-td, -tech-detect` detecção de tecnologia
- `-fr, -follow-redirects` segue redirects
- `-mc <codes>` / `-fc <codes>` casa ou filtra status codes
- `-path <path_or_file>` sonda paths específicos
- `-p, -ports <ports>` sonda portas customizadas
- `-proxy, -http-proxy <url>` encaminha as requisições pelo proxy
- `-tlsi, -tls-impersonate` impersonation TLS experimental
- `-j, -json` saída JSONL
- `-sr, -store-response` armazena artefatos de request/response
- `-srd, -store-response-dir <dir>` diretório customizado para os artefatos armazenados
- `-silent` saída compacta
- `-rl <n>` teto de requisições/segundo
- `-t <n>` threads
- `-timeout <seconds>` timeout da requisição
- `-retries <n>` tentativas de retry
- `-o <file>` arquivo de saída

Baseline seguro para agente em automação:
`httpx-toolkit -l hosts.txt -sc -title -server -td -fr -timeout 10 -retries 1 -rl 50 -t 25 -silent -j -o httpx.jsonl`

Padrões comuns:
- Checagem rápida de host vivo + fingerprint:
  `httpx-toolkit -l hosts.txt -sc -title -server -td -silent -o httpx.txt`
- Sondar paths de admin conhecidos:
  `httpx-toolkit -l hosts.txt -path /,/login,/admin -sc -title -silent -j -o httpx_paths.jsonl`
- Sondar os dois schemes explicitamente:
  `httpx-toolkit -l hosts.txt -nf -sc -title -silent`
- Passada de detecção de vhost:
  `httpx-toolkit -l hosts.txt -vhost -sc -title -silent -j -o httpx_vhost.jsonl`
- Probing instrumentado por proxy:
  `httpx-toolkit -l hosts.txt -sc -title -proxy http://127.0.0.1:48080 -silent -j -o httpx_proxy.jsonl`
- Passada de armazenamento de resposta para parsing de conteúdo posterior:
  `httpx-toolkit -l hosts.txt -fr -sr -srd recon/httpx_store -sc -title -server -cl -ct -location -probe -silent`

Regras críticas de correção:
- Para parsing por máquina, prefira `-j -o <file>`.
- Mantenha `-rl` e `-t` explícitos para throughput reprodutível.
- Use `-nf` quando precisar de probe nos dois schemes a partir de entrada só com host.
- Ao usar `-path` ou `-ports`, mantenha o escopo apertado para evitar inflar o scan por acidente.
- Use `-sr -srd <dir>` quando etapas seguintes precisarem dos artefatos brutos de resposta (extração de JS/rotas, grep, replay).

Regras de uso:
- Use `-silent` para saída amigável a pipeline.
- Use `-mc/-fc` quando etapas seguintes dependerem de classes de resposta específicas.
- Prefira a flag `-proxy` às variáveis de ambiente de proxy global quando só o tráfego do httpx deve passar pelo proxy.
- Não use `-h`/`--help` em execuções rotineiras, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se ocorrerem timeouts demais, reduza `-rl/-t` e/ou aumente `-timeout`.
- Se a saída estiver ruidosa, adicione filtros `-fc` ou filtragem de duplicados `-fd`.
- Se o probing só em HTTPS perder serviços HTTP, rode de novo com `-nf` (e evite `-nfs`).

Em caso de dúvida, consulte web_search com:
`site:docs.projectdiscovery.io httpx <flag> usage`

Complemento: `wafw00f <url>` faz fingerprint do WAF/CDN na frente do alvo
(Cloudflare, Akamai, AWS WAF etc.). Rode uma vez depois que o httpx confirmar
que o host está vivo - a identidade do WAF decide se você deve estrangular o
fuzzing, trocar para conjuntos de payload de evasão, ou assumir bloqueio e
rotear de outro jeito.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
