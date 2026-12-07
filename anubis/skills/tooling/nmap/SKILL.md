---
name: nmap
description: Playbook de CLI do Nmap, fluxo de varredura em duas passadas e perfis contidos e seguros para rodar em sandbox sem virar ruído.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Nmap

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE que está carregado em
> ``anubis.guard``. Alvo fora de escopo = parou na hora.

## Quando usar
O Nmap entra quando você já tem host in-scope e precisa de duas coisas: saber
quais portas respondem e, em seguida, arrancar identidade de serviço, versão e
pistas de configuração de cada porta aberta. Pense nele como o bisturi, não como
o rastelo: para abrir mapa de portas em cima de muitos hosts ou ranges largos,
`naabu` e `masscan` chegam primeiro e mais rápido; o Nmap vem depois para
confirmar e enriquecer o que eles acharam, com NSE, fingerprint de versão e
detecção de SO. Em resumo: aqui estão a sintaxe canônica da CLI, o fluxo de scan
em duas passadas e os perfis contidos que não derrubam o sandbox nem explodem o
orçamento de ruído.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando; sem isso, não roda nada.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP para
  interceptar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``).
  O perfil decide timing, retries e largura de portas, então defina antes.

## Procedimento
Documentação oficial (consulte quando estiver na dúvida sobre uma flag):
- https://nmap.org/book/man-briefoptions.html
- https://nmap.org/book/man.html
- https://nmap.org/book/man-performance.html
- https://nmap.org/book/nse.html (scripts NSE)

Sintaxe canônica:
`nmap [Scan Type(s)] [Options] {target specification}`

### Flags de alto sinal
Descoberta e resolução:
- `-n` não resolve DNS (tira a latência de resolução; default em automação)
- `-Pn` trata todo host como vivo e pula a descoberta (use quando ICMP/ping está
  filtrado, caso contrário o host some como "down" e você perde portas abertas)
- `-sn` ping scan puro: descobre host vivo sem tocar em porta nenhuma
- `-iL <file>` lê a lista de alvos de um arquivo
- `--exclude <hosts>` / `--excludefile <file>` tira hosts do escopo da varredura
- `-6` habilita varredura IPv6

Tipos de scan:
- `-sS` SYN scan (half-open, exige root/privilégio de raw socket; rápido e discreto)
- `-sT` TCP connect scan (fecha o three-way handshake; funciona sem privilégio)
- `-sU` UDP scan (lento e barulhento; só quando a pergunta for sobre serviço UDP)
- `-sV` detecção de versão de serviço
- `--version-intensity <0-9>` regula o esforço do fingerprint de versão (9 manda
  todas as probes; baixe para 2-4 quando quiser menos ruído)
- `-sC` roda o conjunto de scripts NSE default (equivale a `--script=default`)
- `--script <nome|categoria>` roda scripts NSE específicos (ex: `--script=http-title`,
  `--script=vuln`, `--script=smb-os-discovery`)
- `--script-args <k=v,...>` passa argumentos para os scripts NSE
- `-O` detecção de SO (precisa de pelo menos uma porta aberta e uma fechada; exige root)
- `-A` modo agressivo: liga `-sV`, `-sC`, `-O` e traceroute de uma vez (potente, mas
  caro e ruidoso; evite em sandbox contido)
- `--traceroute` traça a rota até o alvo

Seleção de portas:
- `-p <ports>` portas explícitas (`-p-` cobre as 65535 TCP; `-p U:53,T:80` mistura UDP/TCP)
- `--top-ports <n>` as n portas mais comuns pela frequência do Nmap
- `--open` só mostra hosts/portas com estado open (corta o barulho de closed/filtered)
- `-F` fast mode (as 100 portas mais comuns, atalho de `--top-ports 100`)

Timing e controle de carga:
- `-T<0-5>` template de timing (`-T0` paranoid até `-T5` insane; `-T4` é o padrão prático)
- `--min-rate <n>` / `--max-rate <n>` piso e teto de pacotes por segundo (controle
  mais fino que `-T` para segurar ruído sem matar velocidade)
- `--max-retries <n>` limita retransmissões por probe
- `--host-timeout <time>` abandona host que passou do tempo (ex: `90s`, `3m`)
- `--script-timeout <time>` teto de runtime por script NSE
- `--reason` mostra por que cada porta ficou no estado reportado (útil para
  distinguir filtered de closed)
- `-v` / `-vv` aumenta verbosidade (resultados parciais enquanto roda)

Saída:
- `-oN <file>` saída normal legível
- `-oX <file>` saída XML (boa para parsing por máquina)
- `-oG <file>` saída grepable
- `-oA <prefix>` grava os três de uma vez (normal/XML/grepable) com o mesmo prefixo

### Baseline seguro para agente em automação
`nmap -n -Pn --open --top-ports 100 -T4 --max-retries 1 --host-timeout 90s -oA nmap_quick <host>`

### Padrões comuns
- Primeira passada rápida (descoberta de portas):
  `nmap -n -Pn --top-ports 100 --open -T4 --max-retries 1 --host-timeout 90s <host>`
- Passada mínima em portas que importam:
  `nmap -n -Pn -p 22,80,443,8080,8443 --open -T4 --max-retries 1 --host-timeout 90s <host>`
- Enriquecimento de serviço/script só nas portas já descobertas:
  `nmap -n -Pn -sV -sC -p <comma_ports> --script-timeout 30s --host-timeout 3m -oA nmap_services <host>`
- Fallback sem root (quando raw socket não está disponível):
  `nmap -n -Pn -sT --top-ports 100 --open --host-timeout 90s <host>`
- Varredura NSE dirigida numa porta web já confirmada:
  `nmap -n -Pn -sV --script=http-title,http-headers,http-methods -p 80,443,8080,8443 --script-timeout 30s --host-timeout 3m -oA nmap_http <host>`

### Regras críticas de correção
- Defina o alvo de forma explícita, sempre. Nada de range implícito ou herdado.
- Trabalhe em duas passadas: primeiro descoberta de portas, depois enriquecimento
  de serviço/script só no que abriu. Misturar as duas coisas num comando só deixa
  tudo mais lento e mais ruidoso.
- Toda execução precisa de `--host-timeout`. Quando houver scripts NSE no meio,
  acrescente `--script-timeout`: NSE sem teto é a causa número um de scan travado.
- Mantenha a descoberta apertada: portas explícitas ou um `--top-ports` pequeno.
  Só abra o leque quando houver exigência explícita de cobertura ampla.
- Em sandbox, fuja de varredura exaustiva (`-p-`, `--top-ports` muito alto, ranges
  de host largos, `-A`) a menos que peçam claramente.
- Não faça spam de pacote. Comece com o menor conjunto de portas que responde à
  pergunta e só então amplie.
- `naabu`/`masscan` para descoberta ampla; `nmap` para verificação e enriquecimento
  com escopo. Usar o Nmap como scanner de massa é desperdício de tempo e de sinal.

### Regras de uso
- Ligue `-n` por padrão em automação; resolução DNS só atrasa.
- Use `-oA` para gerar artefato reaproveitável sem repetir scan.
- Prefira `-p 22,80,443,8080,8443` ou `--top-ports 100` antes de cogitar algo maior.
- Não chame `-h`/`--help` no uso rotineiro, a menos que seja realmente necessário.
- Para segurar ruído sem baixar o timing inteiro, prefira `--max-rate` a reduzir
  `-T`: você controla pacotes/segundo sem perder os outros ajustes do template.

### Recuperação de falha
- Host aparece como down sem motivo: rode de novo com `-Pn` (ICMP pode estar filtrado).
- Scan travando: aperte o escopo (`-p` ou `--top-ports` menor) e reduza `--max-retries`.
- Scripts demorando demais: coloque ou reduza `--script-timeout`.
- Dúvida se a porta está filtered ou closed: acrescente `--reason` para ver a origem do estado.
- Muito pacote caindo/instabilidade no sandbox: baixe com `--max-rate` e volte para `-sT`.

Em caso de dúvida sobre sintaxe, pesquise com:
`site:nmap.org/book nmap <flag>`

## Evidência a capturar
- Saída bruta da ferramenta junto com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses
priorizadas por exposição, prontas para alimentar as fases seguintes.
