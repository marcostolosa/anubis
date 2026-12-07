---
name: naabu
description: Playbook de CLI do Naabu para port scanning, com entrada de hosts, escolha de tipo de scan, verificação de portas e controles de taxa prontos para pipeline.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Naabu

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE que está carregado em
> ``anubis.guard``. Alvo fora de escopo = parou na hora.

## Quando usar
O Naabu é o port scanner de descoberta do ecossistema ProjectDiscovery: rápido,
escrito em Go, pensado para encaixar em pipeline junto com `subfinder`, `dnsx` e
`httpx`. Use quando precisar varrer portas em muitos hosts com controle de taxa e
saída limpa em JSONL, sem a sobrecarga do Nmap. Ele acha a porta aberta e, com
`-verify`, confirma que ela realmente responde; o trabalho de identificar serviço
e versão continua sendo do `nmap -sV` na passada seguinte. Aqui estão a sintaxe,
a escolha entre scan SYN e CONNECT, a verificação e o ajuste de taxa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando; sem isso, não roda nada.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP para
  interceptar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``).
  O perfil define `-rate`, `-c` e a largura de `-p`/`-top-ports`.

## Procedimento
Documentação oficial:
- https://docs.projectdiscovery.io/opensource/naabu/usage
- https://docs.projectdiscovery.io/opensource/naabu/running
- https://github.com/projectdiscovery/naabu

Sintaxe canônica:
`naabu [flags]`

### Flags de alto sinal
Entrada e portas:
- `-host <host>` host único
- `-list, -l <file>` lista de hosts de um arquivo
- `-p <ports>` portas explícitas (aceita ranges, ex: `-p 1-1000`)
- `-top-ports <n|full>` perfil de top portas (`100`, `1000` ou `full`)
- `-exclude-ports <ports>` tira portas específicas do scan
- `-exclude-hosts <hosts>` / `-exclude-file <file>` exclui hosts do escopo

Scan e rede:
- `-scan-type <s|c|syn|connect>` scan SYN (`s`/`syn`) ou CONNECT (`c`/`connect`)
- `-Pn` pula a descoberta de host e trata todos como vivos
- `-rate <n>` pacotes por segundo
- `-c <n>` número de workers concorrentes
- `-timeout <ms>` timeout por probe, em milissegundos
- `-retries <n>` tentativas de retry por porta
- `-proxy <socks5://host:port>` encaminha o scan por proxy SOCKS5
- `-source-ip <ip>` força o IP de origem
- `-interface <iface>` escolhe a interface de saída

Verificação e saída:
- `-verify` reconfere cada porta aberta com um handshake TCP completo (mata falso-positivo de SYN)
- `-j, -json` saída em JSONL
- `-silent` saída compacta, só os resultados
- `-o <file>` arquivo de saída
- `-nmap-cli <cmd>` dispara um comando nmap automaticamente nas portas encontradas
  (ex: `-nmap-cli 'nmap -sV'`), útil para emendar descoberta e fingerprint num passo só

### Baseline seguro para agente em automação
`naabu -list hosts.txt -top-ports 100 -scan-type c -Pn -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -j -o naabu.jsonl`

### Padrões comuns
- Top portas com taxa controlada:
  `naabu -list hosts.txt -top-ports 100 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -o naabu.txt`
- Varredura focada em portas web:
  `naabu -list hosts.txt -p 80,443,8080,8443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Checagem rápida de host único:
  `naabu -host target.tld -p 22,80,443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify`
- Modo SYN como root (se disponível):
  `sudo naabu -list hosts.txt -top-ports 100 -scan-type syn -rate 500 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Descoberta + fingerprint em um comando (naabu acha, nmap confirma):
  `naabu -list hosts.txt -top-ports 100 -scan-type c -rate 300 -c 25 -verify -silent -nmap-cli 'nmap -sV -oA naabu_nmap'`

### Regras críticas de correção
- Use `-scan-type connect` quando rodar sem root/raw socket. SYN precisa de privilégio
  e falha silenciosamente ou com erro de socket se não tiver.
- Defina `-timeout` sempre e lembre: é em milissegundos, não em segundos. `-timeout 1000`
  é 1 segundo; `-timeout 1` é praticamente impossível de responder e some tudo.
- Defina `-rate` de forma explícita. Deixar no padrão num sandbox apertado gera scan
  instável, com perda de porta e ruído desnecessário.
- Mantenha o escopo de portas apertado: portas explícitas ou `-top-ports` pequeno, a
  menos que peçam cobertura ampla de verdade.
- Não faça spam de tráfego. Comece com o menor conjunto de portas útil e com
  rate/workers conservadores, depois amplie se precisar.
- Rode `-verify` antes de entregar portas para a próxima ferramenta. O scan SYN
  produz falso-positivo com facilidade; o verify confirma com handshake completo e
  evita que você gaste `nmap`/`httpx` em porta que não existe.

### Regras de uso
- Deixe o comportamento de descoberta de host explícito (`-Pn` ou descoberta default,
  conforme o caso), para não ficar na dependência de ICMP.
- Use `-j -o <file>` em pipeline: JSONL é parseável e encadeia direto com `httpx`.
- Prefira `-p 22,80,443,8080,8443` ou `-top-ports 100` antes de cogitar algo maior.
- Não chame `-h`/`--help` no fluxo normal, a menos que seja realmente necessário.

### Recuperação de falha
- Erro de socket privilegiado: troque para `-scan-type c`.
- Scan lento ou com perda: reduza `-rate`, reduza `-c` e aperte `-p`/`-top-ports`.
- Muitos hosts aparecendo como down: compare a execução com e sem `-Pn` para isolar se
  é filtro de ICMP ou host realmente morto.

Em caso de dúvida sobre sintaxe, pesquise com:
`site:docs.projectdiscovery.io naabu <flag> usage`

## Evidência a capturar
- Saída bruta da ferramenta junto com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses
priorizadas por exposição, prontas para alimentar as fases seguintes.
