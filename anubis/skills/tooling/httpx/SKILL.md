---
name: httpx
description: Playbook de CLI do httpx (ProjectDiscovery) para probing HTTP, com as flags exatas de probe, fingerprint e padrões de saída seguros para automação.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do httpx

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE que está carregado em
> ``anubis.guard``. Alvo fora de escopo = parou na hora.

## Quando usar
O httpx é o probe HTTP do pipeline: pega a lista de hosts resolvidos e descobre quais
falam HTTP/HTTPS de fato, em que porta, com que status code, título, servidor e stack
de tecnologia. É o filtro que separa host vivo de host morto antes de qualquer fuzzing
ou varredura de vulnerabilidade, e o ponto onde você coleta o primeiro retrato de cada
alvo web. Entra logo depois de `subfinder`/`dnsx`/`naabu` e alimenta `nuclei` e as fases
de exploração. Aqui estão a sintaxe, as flags de probe exatas e os padrões de saída que
encaixam no resto do fluxo sem gerar ruído desnecessário.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando; sem isso, não roda nada.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP para
  interceptar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``).
  Aqui o par `-rl`/`-t` é o que define quanto tráfego você joga no alvo.

## Procedimento
> BINÁRIO: use `httpx-toolkit` (ProjectDiscovery). O comando `httpx` cru é o cliente
> do python-httpx, com flags completamente diferentes. NÃO chame `httpx` direto, ou
> você acaba rodando a ferramenta errada com os argumentos errados.

Documentação oficial:
- https://docs.projectdiscovery.io/opensource/httpx/usage
- https://docs.projectdiscovery.io/opensource/httpx/running
- https://github.com/projectdiscovery/httpx

Sintaxe canônica:
`httpx-toolkit [flags]`

### Flags de alto sinal
Entrada e scheme:
- `-u, -target <url>` alvo único
- `-l, -list <file>` lista de alvos de um arquivo
- `-nf, -no-fallback` sonda HTTP e HTTPS no mesmo host (não escolhe um só)
- `-nfs, -no-fallback-scheme` prende no scheme informado, sem troca automática
- `-p, -ports <ports>` sonda portas customizadas além das padrão
- `-path <path_or_file>` sonda paths específicos (string ou arquivo de paths)

Fingerprint e dados da resposta:
- `-sc, -status-code` status code
- `-title` título da página
- `-server, -web-server` header Server
- `-td, -tech-detect` detecção de tecnologia (via Wappalyzer embutido)
- `-cl, -content-length` tamanho do corpo
- `-ct, -content-type` tipo de conteúdo
- `-location` header Location dos redirects
- `-probe` anexa o resultado do probe (success/failed) a cada linha
- `-fr, -follow-redirects` segue redirects
- `-vhost` detecta se o host serve por virtual host

Filtro de resposta:
- `-mc <codes>` casa só os status codes informados
- `-fc <codes>` filtra fora os status codes informados
- `-fd` filtra duplicados (bom para cortar páginas repetidas)

Rede e proxy:
- `-proxy, -http-proxy <url>` encaminha as requisições pelo proxy
- `-tlsi, -tls-impersonate` impersonation TLS experimental (ajuda contra fingerprint de cliente)
- `-rl <n>` teto de requisições por segundo
- `-t <n>` número de threads
- `-timeout <seconds>` timeout por requisição (em segundos, diferente do naabu)
- `-retries <n>` tentativas de retry

Saída e armazenamento:
- `-j, -json` saída em JSONL
- `-sr, -store-response` guarda os artefatos de request/response em disco
- `-srd, -store-response-dir <dir>` diretório customizado para os artefatos guardados
- `-silent` saída compacta
- `-o <file>` arquivo de saída

### Baseline seguro para agente em automação
`httpx-toolkit -l hosts.txt -sc -title -server -td -fr -timeout 10 -retries 1 -rl 50 -t 25 -silent -j -o httpx.jsonl`

### Padrões comuns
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
- Armazenar resposta para parsing de conteúdo posterior:
  `httpx-toolkit -l hosts.txt -fr -sr -srd recon/httpx_store -sc -title -server -cl -ct -location -probe -silent`

### Regras críticas de correção
- Para parsing por máquina, use `-j -o <file>`; texto cru só serve para leitura humana.
- Mantenha `-rl` e `-t` explícitos para ter throughput reprodutível entre execuções.
- Use `-nf` quando a entrada tiver só o host (sem scheme) e você precisar cobrir HTTP e
  HTTPS; sem isso o httpx escolhe um scheme e pode perder o serviço do outro lado.
- Com `-path` ou `-ports`, segure o escopo: cada path/porta extra multiplica as
  requisições e infla o scan sem você perceber.
- Use `-sr -srd <dir>` quando as etapas seguintes precisarem do corpo bruto da resposta
  (extração de JS/rotas, grep de segredo, replay). Sem armazenar, você sonda de novo.

### Regras de uso
- Use `-silent` para saída amigável a pipeline.
- Use `-mc`/`-fc` quando a etapa seguinte depender de uma classe de resposta específica
  (ex: só 200, ou tudo menos 404).
- Prefira a flag `-proxy` às variáveis de ambiente de proxy global quando só o tráfego
  do httpx deve passar pelo proxy; assim você não contamina as outras ferramentas.
- Não chame `-h`/`--help` em execução rotineira, a menos que seja realmente necessário.

### Recuperação de falha
- Timeouts demais: reduza `-rl`/`-t` e/ou aumente `-timeout`.
- Saída ruidosa: aplique `-fc` nos códigos de lixo e `-fd` para cortar duplicados.
- Probing só em HTTPS perdendo serviço HTTP: refaça com `-nf` (e evite `-nfs`, que trava o scheme).

Em caso de dúvida sobre sintaxe, pesquise com:
`site:docs.projectdiscovery.io httpx <flag> usage`

Complemento: `wafw00f <url>` faz o fingerprint do WAF/CDN na frente do alvo
(Cloudflare, Akamai, AWS WAF e por aí vai). Rode uma vez depois que o httpx confirmar
que o host está vivo. A identidade do WAF muda a sua decisão seguinte: estrangular o
fuzzing, trocar para conjunto de payload de evasão, ou assumir que vai apanhar de
bloqueio e rotear por outro caminho.

## Evidência a capturar
- Saída bruta da ferramenta junto com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses
priorizadas por exposição, prontas para alimentar as fases seguintes.
