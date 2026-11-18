---
name: subfinder
description: Sintaxe de enumeração passiva de subdomínios do Subfinder, controles de fonte e padrões de saída prontos para pipeline.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/subfinder.md
---

# Playbook CLI do Subfinder

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe de enumeração passiva de subdomínios do Subfinder, controles de fonte e
padrões de saída prontos para pipeline.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/opensource/subfinder/usage
- https://docs.projectdiscovery.io/opensource/subfinder/running
- https://github.com/projectdiscovery/subfinder

Sintaxe canônica:
`subfinder [flags]`

Flags de alto sinal:
- `-d <domain>` domínio único
- `-dL <file>` lista de domínios
- `-all` inclui todas as fontes
- `-recursive` usa fontes com capacidade recursiva
- `-s <sources>` inclui fontes específicas
- `-es <sources>` exclui fontes específicas
- `-rl <n>` limite global de taxa
- `-rls <source=n/s,...>` limites de taxa por fonte
- `-proxy <http://host:port>` encaminha as requisições de saída para as fontes pelo proxy
- `-silent` saída compacta
- `-o <file>` arquivo de saída
- `-oJ, -json` saída JSONL
- `-cs, -collect-sources` inclui metadados de fonte (saída `-oJ`)
- `-nW, -active` mostra só subdomínios ativos
- `-timeout <seconds>` timeout da requisição
- `-max-time <minutes>` teto geral de enumeração

Baseline seguro para agente em automação:
`subfinder -d example.com -all -recursive -rl 20 -timeout 30 -silent -oJ -o subfinder.jsonl`

Padrões comuns:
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

Regras críticas de correção:
- `-cs` só é útil com saída JSON (`-oJ`).
- Muitas fontes exigem API key na config do provider; resultado baixo pode ser problema de config, não do alvo.
- `-nW` faz resolução/filtragem ativa e pode descartar hits que só existem passivamente.
- Mantenha a enumeração passiva primeiro, depois valide com `httpx`.

Regras de uso:
- Mantenha os arquivos de saída explícitos ao encadear com `httpx`/`nuclei`.
- Use `-rl/-rls` quando os providers estrangularem com agressividade.
- Não use `-h`/`--help` em tarefas rotineiras, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se os resultados vierem baixos sem motivo, rode de novo com `-all` e confira a config de provider/API keys.
- Se aparecerem erros de provider, reduza `-rl` e aplique `-rls` por fonte.
- Se as execuções demorarem demais, reduza o escopo ou divida os domínios em lotes.

Em caso de dúvida, consulte web_search com:
`site:docs.projectdiscovery.io subfinder <flag> usage`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
