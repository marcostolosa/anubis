---
name: nuclei
description: Montagem correta do comando Nuclei, escolha de templates e controle fino de execução em alto volume, com saída estruturada para automação.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Nuclei

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Bateu num alvo fora de escopo, para na hora.

## Quando usar

Quando preciso varrer um ou muitos alvos atrás de vulnerabilidades conhecidas,
misconfigs e exposições usando a base de templates da comunidade, com a execução
amarrada: template bem escolhido, taxa controlada e saída em JSON pronta para o
pipeline consumir. O Nuclei é o motor de detecção por assinatura do fluxo: ele
confirma o que o fingerprint apontou e levanta hipóteses priorizadas, sem
substituir o teste manual nem a análise de lógica.

Casos típicos:
- Validar em massa uma lista de hosts/URLs saída do recon (subdomínios,
  endpoints vivos) contra CVEs e misconfigs.
- Rodar um corte por severidade quando o tempo é curto e só interessa
  critical/high.
- Checar uma tecnologia específica (WordPress, Jira, Confluence, etc.) via tags
  ou templates dedicados.

## Pré-requisitos / escopo

- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando. Sem exceção.
- Sandbox de pé; proxy de evidência ativo sempre que houver tráfego HTTP para
  captura.
- Perfil de ruído e budget já decididos (``quiet``/``balanced``/``aggressive``):
  é ele que define o quão agressivo você deixa `-rl`, `-c` e `-bs`.
- Templates atualizados. Em automação, prefira controlar a atualização de forma
  explícita e previsível (abaixo) a deixar o update automático disparar no meio
  de uma execução.

## Procedimento

Docs oficiais:
- https://docs.projectdiscovery.io/opensource/nuclei/running
- https://docs.projectdiscovery.io/opensource/nuclei/mass-scanning-cli
- https://github.com/projectdiscovery/nuclei

Sintaxe canônica:
`nuclei [flags]`

### Flags de alto sinal

- `-u, -target <url>` alvo único
- `-l, -list <file>` arquivo de alvos
- `-im, -input-mode <mode>` list/burp/jsonl/yaml/openapi/swagger
- `-t, -templates <path|tag>` caminho(s) de template explícito(s)
- `-tags <tag1,tag2>` executa por tag
- `-s, -severity <critical,high,...>` filtro de severidade
- `-as, -automatic-scan` scan automático mapeado por tecnologia
- `-ni, -no-interactsh` desativa requisições OAST/interactsh
- `-rl, -rate-limit <n>` teto global de taxa de requisições
- `-c, -concurrency <n>` concorrência de templates
- `-bs, -bulk-size <n>` hosts em paralelo por template
- `-timeout <seconds>` timeout da requisição
- `-retries <n>` retries
- `-stats` saída periódica de estatísticas do scan
- `-silent` saída só com findings
- `-j, -jsonl` saída JSONL
- `-o <file>` arquivo de saída

### Flags que afinam a execução (uso real)

Estas não estavam no baseline mas fazem diferença na mão de quem opera:

- `-etags <tags>` exclui tags (tira classes de template barulhentas sem perder o resto).
- `-es, -exclude-severity <sev>` exclui severidades (ex.: cortar `info`).
- `-id, -template-id <id>` roda templates por id específico; `-eid, -exclude-id <id>` exclui por id.
- `-et, -exclude-templates <path>` tira templates ou pastas pontuais de uma execução ampla.
- `-H, -header <header>` injeta header/cookie em todas as requisições (útil para alvo autenticado dentro do escopo).
- `-V, -var <chave=valor>` injeta variáveis que os templates consomem.
- `-proxy <url>` roteia pelo proxy de evidência (Burp/mitmproxy) para capturar request/response.
- `-sr, -store-resp` e `-srd, -store-resp-dir <dir>` guardam as respostas HTTP em disco: evidência bruta para o finding.
- `-mhe, -max-host-error <n>` desiste de um host depois de N erros de conexão, evitando queimar tempo em alvo morto.
- `-fr, -follow-redirects` e `-mr, -max-redirects <n>` controlam o comportamento de redirect (alguns templates só batem seguindo o 30x).
- `-interactsh-server <url>` aponta OAST para um servidor próprio quando o público não serve.
- `-me, -markdown-export <dir>` e `-se, -sarif-export <file>` exportam em formatos de relatório/CI além do JSONL.
- `-validate` valida a sintaxe de templates antes de rodar; bom para checar template customizado.
- `-duc, -disable-update-check` desliga a checagem de atualização automática, deixando a execução determinística.
- `-resume <file>` retoma um scan interrompido a partir do estado salvo.

Baseline seguro para agente em automação:
`nuclei -l targets.txt -as -s critical,high -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -silent -j -o nuclei.jsonl`

Padrões comuns:
- Scan focado em severidade:
  `nuclei -u https://target.tld -s critical,high -silent -o nuclei_high.txt`
- Scan controlado dirigido por lista:
  `nuclei -l targets.txt -as -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -j -o nuclei.jsonl`
- Execução dirigida por tag:
  `nuclei -l targets.txt -tags cve,misconfig -s critical,high,medium -silent`
- Templates explícitos:
  `nuclei -l targets.txt -t http/cves/ -t dns/ -rl 30 -c 10 -bs 10 -j -o nuclei_templates.jsonl`
- Execução determinística sem OAST:
  `nuclei -l targets.txt -as -s critical,high -ni -stats -rl 30 -c 10 -bs 10 -timeout 10 -retries 1 -j -o nuclei_no_oast.jsonl`
- Scan por tecnologia, roteando pelo proxy e guardando as respostas:
  `nuclei -l targets.txt -tags wordpress -proxy http://127.0.0.1:8080 -sr -srd ./nuclei-resp -j -o nuclei_wp.jsonl`

### Regras críticas de correção

- Sempre dê um método de seleção de template (`-as`, `-t` ou `-tags`). Rodar tudo
  sem escopo gera ruído, demora e findings que você não consegue explicar.
- Mantenha `-rl`, `-c` e `-bs` explícitos. Uso de recurso tem que ser previsível,
  tanto para o alvo quanto para o seu budget de ruído.
- Ligue `-ni` quando saída para interactsh/OAST não é esperada ou não é permitida
  no engajamento.
- Use saída estruturada (`-j -o <file>`) sempre que a execução for alimentar
  automação. Texto solto não parseia.

### Regras de uso

- Comece apertado: severidade, tags ou templates. Abra o escopo só depois que
  entender o alvo. Execução explicável vale mais que execução ampla.
- Retries conservadores (`-retries 1`), salvo instabilidade de transporte
  comprovada. Retry alto mascara problema de rede e infla o tempo.
- Não use `-h`/`--help` na operação rotineira a menos que seja estritamente
  necessário.
- Antes de rodar em massa, mande um alvo isolado para calibrar taxa e confirmar
  que a saída está parseando.

### Encadeamento com o resto do fluxo

- Alimente o `-l` com a lista de hosts/URLs vivos saída do recon de superfície.
- Os findings de parâmetro e endpoint saem daqui para fuzzing e para os scanners
  específicos (dalfox para XSS, wapiti para a varredura black-box ampla, wpscan
  quando o template de WordPress bater).
- Confirme no proxy de evidência a request/response de cada finding que for
  escalar: template bate, mas a prova é o par requisição/resposta.

### Recuperação de falha

- Degradou o desempenho: reduza `-c`/`-bs` antes de mexer no `-rl`. Concorrência
  pesa mais que taxa bruta.
- Findings vieram vazios sem motivo: cheque a seleção de template (`-as` versus
  `-t`/`-tags` explícitos) e se os templates estão atualizados.
- Scan demorando demais: encolha o conjunto de alvos e aperte os filtros de
  template/severidade. Use `-mhe` para largar hosts mortos cedo.
- Muitos erros de conexão: confirme resolução de DNS e alcance do alvo antes de
  culpar a ferramenta.

Em caso de dúvida, consulte web_search com:
`site:docs.projectdiscovery.io nuclei <flag> running`

## Evidência a capturar

- Saída bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versão da ferramenta.
- Quando roteado pelo proxy, a request/response HTTP que confirma o finding.
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada

Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e
hipóteses priorizadas por exposição, cada finding atrelado ao template que o
disparou e ao comando que o gerou.
