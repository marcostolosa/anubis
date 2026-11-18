---
name: naabu
description: Sintaxe de port scanning do Naabu com entrada de hosts, tipo de scan, verificação e controles de taxa.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/naabu.md
---

# Playbook CLI do Naabu

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe de port scanning do Naabu com entrada de hosts, tipo de scan, verificação
e controles de taxa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/opensource/naabu/usage
- https://docs.projectdiscovery.io/opensource/naabu/running
- https://github.com/projectdiscovery/naabu

Sintaxe canônica:
`naabu [flags]`

Flags de alto sinal:
- `-host <host>` host único
- `-list, -l <file>` lista de hosts
- `-p <ports>` portas explícitas (aceita ranges)
- `-top-ports <n|full>` perfil de top portas
- `-exclude-ports <ports>` exclusões
- `-scan-type <s|c|syn|connect>` scan SYN ou CONNECT
- `-Pn` pula a descoberta de host
- `-rate <n>` pacotes por segundo
- `-c <n>` número de workers
- `-timeout <ms>` timeout por probe, em milissegundos
- `-retries <n>` tentativas de retry
- `-proxy <socks5://host:port>` proxy SOCKS5
- `-verify` verifica as portas abertas descobertas
- `-j, -json` saída JSONL
- `-silent` saída compacta
- `-o <file>` arquivo de saída

Baseline seguro para agente em automação:
`naabu -list hosts.txt -top-ports 100 -scan-type c -Pn -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -j -o naabu.jsonl`

Padrões comuns:
- Top portas com taxa controlada:
  `naabu -list hosts.txt -top-ports 100 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -o naabu.txt`
- Varredura focada em portas web:
  `naabu -list hosts.txt -p 80,443,8080,8443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Checagem rápida de host único:
  `naabu -host target.tld -p 22,80,443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify`
- Modo SYN como root (se disponível):
  `sudo naabu -list hosts.txt -top-ports 100 -scan-type syn -rate 500 -c 25 -timeout 1000 -retries 1 -verify -silent`

Regras críticas de correção:
- Use `-scan-type connect` ao rodar sem root/acesso privilegiado a raw socket.
- Sempre defina `-timeout` explicitamente; ele é em milissegundos.
- Defina `-rate` explicitamente para evitar scans instáveis ou ruidosos.
- `-timeout` é em milissegundos, não em segundos.
- Mantenha o escopo de portas apertado: prefira portas importantes explícitas ou um valor pequeno de `-top-ports`, a menos que cobertura mais ampla seja exigida explicitamente.
- Não faça spam de tráfego; comece com o menor conjunto de portas útil e configurações conservadoras de rate/workers.
- Prefira `-verify` antes de entregar portas para scanners seguintes.

Regras de uso:
- Mantenha o comportamento de descoberta de host explícito (`-Pn` ou descoberta default).
- Use `-j -o <file>` para pipelines de automação.
- Prefira `-p 22,80,443,8080,8443` ou `-top-ports 100` antes de considerar varreduras maiores.
- Não use `-h`/`--help` no fluxo normal, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se ocorrerem erros de socket privilegiado, troque para `-scan-type c`.
- Se os scans estiverem lentos ou com perda, reduza `-rate`, reduza `-c` e aperte `-p`/`-top-ports`.
- Se muitos hosts aparecerem como down, compare execuções com e sem `-Pn`.

Em caso de dúvida, consulte web_search com:
`site:docs.projectdiscovery.io naabu <flag> usage`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
