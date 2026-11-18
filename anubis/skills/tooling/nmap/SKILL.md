---
name: nmap
description: Sintaxe canônica do Nmap na CLI, fluxo de scan em duas passadas e padrões de varredura limitados e seguros para sandbox.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/nmap.md
---

# Playbook CLI do Nmap

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe canônica do Nmap na CLI, fluxo de scan em duas passadas e padrões de
varredura limitados e seguros para sandbox.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://nmap.org/book/man-briefoptions.html
- https://nmap.org/book/man.html
- https://nmap.org/book/man-performance.html

Sintaxe canônica:
`nmap [Scan Type(s)] [Options] {target specification}`

Flags de alto sinal:
- `-n` pula a resolução DNS
- `-Pn` pula a descoberta de host quando ICMP/ping está filtrado
- `-sS` scan SYN (root/privilegiado)
- `-sT` scan TCP connect (sem privilégio de raw socket)
- `-sV` detecta versões de serviço
- `-sC` roda os scripts NSE default
- `-p <ports>` portas explícitas (`-p-` para todas as portas TCP)
- `--top-ports <n>` varredura rápida de portas comuns
- `--open` mostra só hosts com portas abertas
- `-T<0-5>` template de timing (`-T4` é comum)
- `--max-retries <n>` limita retransmissões
- `--host-timeout <time>` desiste de hosts muito lentos
- `--script-timeout <time>` limita o runtime dos scripts NSE
- `-oA <prefix>` saída nos formatos normal/XML/grepable

Baseline seguro para agente em automação:
`nmap -n -Pn --open --top-ports 100 -T4 --max-retries 1 --host-timeout 90s -oA nmap_quick <host>`

Padrões comuns:
- Primeira passada rápida:
  `nmap -n -Pn --top-ports 100 --open -T4 --max-retries 1 --host-timeout 90s <host>`
- Passada mínima em portas importantes:
  `nmap -n -Pn -p 22,80,443,8080,8443 --open -T4 --max-retries 1 --host-timeout 90s <host>`
- Enriquecimento de serviço/script nas portas descobertas:
  `nmap -n -Pn -sV -sC -p <comma_ports> --script-timeout 30s --host-timeout 3m -oA nmap_services <host>`
- Fallback sem root:
  `nmap -n -Pn -sT --top-ports 100 --open --host-timeout 90s <host>`

Regras críticas de correção:
- Sempre defina o escopo do alvo explicitamente.
- Prefira scan em duas passadas: passada de descoberta, depois passada de enriquecimento.
- Sempre defina um limite de timeout com `--host-timeout`; adicione `--script-timeout` sempre que houver scripts NSE envolvidos.
- Mantenha os scans de descoberta apertados: use portas importantes explícitas ou um perfil pequeno de `--top-ports`, a menos que cobertura mais ampla seja exigida explicitamente.
- Em execuções em sandbox, evite varreduras exaustivas (`-p-`, `--top-ports` muito alto ou ranges de host largos), a menos que exigido explicitamente.
- Não faça spam de tráfego; comece com o menor conjunto de portas que responde à pergunta.
- Prefira `naabu` para descoberta ampla de portas; use `nmap` para verificação/enriquecimento com escopo.

Regras de uso:
- Adicione `-n` por default em automação para evitar atraso de DNS.
- Use `-oA` para artefatos reutilizáveis.
- Prefira `-p 22,80,443,8080,8443` ou `--top-ports 100` antes de considerar varreduras maiores.
- Não use `-h`/`--help` no uso rotineiro, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se o host aparecer como down inesperadamente, rode de novo com `-Pn`.
- Se o scan travar, aperte o escopo (`-p` ou `--top-ports` menor) e reduza os retries.
- Se os scripts demorarem demais, adicione `--script-timeout`.

Em caso de dúvida, consulte web_search com:
`site:nmap.org/book nmap <flag>`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
