---
name: subfinder
description: Playbook de CLI do Subfinder para enumeração passiva de subdomínios, com controle de fontes, limites de taxa e saída pronta para encaixar no pipeline.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Subfinder

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE que está carregado em
> ``anubis.guard``. Alvo fora de escopo = parou na hora.

## Quando usar
O Subfinder faz enumeração passiva de subdomínios: ele consulta fontes públicas
(motores de busca, bases de certificate transparency, arquivos de DNS passivo,
APIs de terceiros) e nunca manda pacote para o alvo. É a primeira peça do pipeline
de recon de superfície, o que levanta a lista de candidatos que depois `dnsx`
resolve e `httpx` confirma vivos. Por ser passivo, ele é discreto e não consome
budget de ruído contra o alvo; o preço é que a qualidade do resultado depende das
fontes configuradas e das API keys. Aqui estão a sintaxe, o controle de fontes, os
limites de taxa e os formatos de saída que encaixam no resto do fluxo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando; sem isso, não roda nada.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP para
  interceptar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``).
  Como o tráfego vai para as fontes e não para o alvo, aqui o `-rl` controla o
  consumo das APIs, não o ruído contra o alvo.

## Procedimento
Documentação oficial:
- https://docs.projectdiscovery.io/opensource/subfinder/usage
- https://docs.projectdiscovery.io/opensource/subfinder/running
- https://github.com/projectdiscovery/subfinder

Sintaxe canônica:
`subfinder [flags]`

### Flags de alto sinal
Entrada e fontes:
- `-d <domain>` domínio único
- `-dL <file>` lista de domínios de um arquivo
- `-all` liga todas as fontes disponíveis (resultado mais amplo, mais lento)
- `-recursive` usa as fontes que suportam enumeração recursiva
- `-s <sources>` restringe a fontes específicas (ex: `-s crtsh,virustotal`)
- `-es <sources>` exclui fontes específicas
- `-ls, -list-sources` lista todas as fontes que o binário conhece

Taxa e rede:
- `-rl <n>` limite global de requisições por segundo
- `-rls <source=n/s,...>` limite de taxa por fonte, individualmente
- `-proxy <http://host:port>` encaminha as requisições de saída às fontes pelo proxy
- `-timeout <seconds>` timeout por requisição a uma fonte
- `-max-time <minutes>` teto geral de duração da enumeração

Validação e saída:
- `-nW, -active` resolve e mostra só os subdomínios ativos (faz checagem ativa)
- `-silent` saída compacta, só os subdomínios
- `-o <file>` arquivo de saída
- `-oJ, -json` saída em JSONL
- `-cs, -collect-sources` inclui a atribuição de fonte de cada hit (exige saída `-oJ`)

### Baseline seguro para agente em automação
`subfinder -d example.com -all -recursive -rl 20 -timeout 30 -silent -oJ -o subfinder.jsonl`

### Padrões comuns
- Enumeração passiva padrão:
  `subfinder -d example.com -silent -o subs.txt`
- Enumeração passiva com fontes amplas:
  `subfinder -d example.com -all -recursive -silent -o subs_all.txt`
- Execução multi-domínio:
  `subfinder -dL domains.txt -all -recursive -rl 20 -silent -o subfinder_out.txt`
- Saída JSONL com atribuição de fonte:
  `subfinder -d example.com -all -oJ -cs -o subfinder_sources.jsonl`
- Enumeração passiva via proxy explícito:
  `subfinder -d example.com -all -recursive -proxy http://127.0.0.1:48080 -silent -oJ -o subfinder_proxy.jsonl`
- Só subdomínios já ativos (passivo + validação no mesmo passo):
  `subfinder -d example.com -all -nW -silent -o subs_active.txt`

### Regras críticas de correção
- `-cs` só faz sentido com saída JSON (`-oJ`); em texto cru a atribuição de fonte não aparece.
- Muitas fontes exigem API key configurada no provider (`$HOME/.config/subfinder/provider-config.yaml`).
  Resultado baixo quase sempre é problema de configuração, não de alvo sem subdomínio.
- `-nW`/`-active` faz resolução e filtragem ativa; pode descartar hits que só existem
  na base passiva (host desligado no momento, mas que ainda interessa ao mapa).
- Mantenha a ordem: enumere passivo primeiro, depois valide com `httpx` (ou `dnsx`).
  Não pule a etapa de resolução antes de jogar a lista nos scanners.

### Regras de uso
- Deixe o arquivo de saída explícito ao encadear com `dnsx`/`httpx`/`nuclei`.
- Use `-rl`/`-rls` quando os providers começarem a estrangular; o `-rls` por fonte
  resolve o caso de uma única API agressiva sem frear o resto.
- Não chame `-h`/`--help` em tarefa rotineira, a menos que seja realmente necessário.

### Recuperação de falha
- Resultado baixo sem motivo: rode com `-all` e confira a config de providers/API keys.
- Erros de provider pipocando: reduza `-rl` e aplique `-rls` na fonte reclamona.
- Execução demorando demais: reduza o escopo, use `-max-time` como teto ou quebre a
  lista de domínios em lotes menores.

Em caso de dúvida sobre sintaxe, pesquise com:
`site:docs.projectdiscovery.io subfinder <flag> usage`

## Evidência a capturar
- Saída bruta da ferramenta junto com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses
priorizadas por exposição, prontas para alimentar as fases seguintes.
