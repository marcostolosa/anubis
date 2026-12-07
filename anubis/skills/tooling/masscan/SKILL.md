---
name: masscan
description: "Playbook de CLI do masscan: varredura assíncrona de ranges grandes em velocidade de internet, com controle de taxa, exclusões e saída estruturada."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do masscan

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE que está carregado em
> ``anubis.guard``. Alvo fora de escopo = parou na hora.

## Quando usar
O masscan é o rastelo de internet-scale: ele transmite pacotes de forma assíncrona
(stack TCP próprio, não espera resposta antes de mandar o próximo) e varre ranges
enormes de IP em minutos. Use quando a pergunta for "quais ip:porta respondem neste
bloco CIDR?" sobre uma superfície grande, antes de qualquer fingerprint detalhado.
Ele responde rápido e com pouca profundidade de propósito: a identificação fina de
serviço e versão fica para `nmap`/`naabu` em cima da lista curta de portas abertas
que o masscan devolve. A sintaxe de linha de comando é parecida de propósito com a
do Nmap, mas o motor é outro, então os perfis de taxa e exclusão precisam de atenção.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando; sem isso, não roda nada.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP para
  interceptar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``).
  Em masscan o perfil manda direto no `--rate`, que é o que decide ruído e estabilidade.

## Procedimento
Documentação oficial:
- https://github.com/robertdavidgraham/masscan

Sintaxe canônica:
`masscan <ranges> -p<ports> [flags]`

### Flags de alto sinal
- `-p<ports>` portas a varrer (ex: `-p80,443,8080` ou `-p0-65535`; aceita `U:` para UDP)
- `--rate <n>` pacotes por segundo transmitidos (o controle de carga que mais importa)
- `--range <cidr>` alvo em notação CIDR (também aceito como argumento posicional)
- `--excludefile <file>` arquivo de exclusões (CIDRs que o scan nunca toca)
- `--exclude <range>` exclui um range direto na linha de comando
- `-e <iface>` interface de rede de saída
- `--router-ip <ip>` IP do gateway, quando a detecção automática falha
- `--banners` coleta banners dos serviços que responderem (handshake completo, mais ruído)
- `--ports` sinônimo de `-p` na forma longa
- `--wait <n>` segundos de espera por respostas depois de terminar de transmitir
  (padrão 10; use `--wait 0` para encerrar assim que a transmissão acaba)
- `--open` / `--open-only` reporta só portas abertas
- `-oJ <file>` saída em JSON
- `-oX <file>` saída em XML
- `-oL <file>` saída em formato de lista (texto cru)
- `-oG <file>` saída grepable
- `-c <file>` carrega configuração de um arquivo
- `--echo` imprime a configuração atual em formato de arquivo (bom para salvar e repetir)

### Baseline seguro para agente em automação
`masscan 10.0.0.0/24 -p80,443,8080,8443 --rate 1000 -oJ masscan.json`

### Padrões comuns
- Range com portas web: `masscan <cidr> -p80,443,8080,8443 --rate 1000 -oJ masscan.json`
- Todas as portas (lento, ruidoso): `masscan <cidr> -p0-65535 --rate 2000 -oJ masscan_full.json`
- Com exclusões do escopo aplicadas: `masscan <cidr> -p80,443 --excludefile scope_exclude.txt --rate 1000 -oJ masscan.json`
- Coleta de banner junto com a porta: `masscan <cidr> -p80,443 --banners --rate 500 -oJ masscan_banners.json`
- Salvar a config para reexecução idêntica: `masscan <cidr> -p80,443 --rate 1000 --echo > scan.conf` e depois `masscan -c scan.conf`

### Regras de uso
- Precisa de root/raw socket. Rode com o privilégio adequado ou a transmissão falha de cara.
- Comece com `--rate` conservador. Taxa alta demais derruba o link do sandbox, enche
  de retransmissão e ainda sufoca o próprio coletor de respostas: você perde porta
  aberta por excesso de velocidade, não por falta.
- Use `--excludefile` sempre que o escopo tiver recortes. O masscan varre o range
  inteiro sem dó, então a lista de exclusão é a sua rede de segurança contra bater em
  IP fora de escopo.
- O masscan só te diz que a porta está aberta, não o que roda nela. Entregue a lista
  de ip:porta para `nmap -sV`/`naabu -verify` fazer o fingerprint fino.
- Em superfície pequena ou host único, `naabu` costuma ser mais prático; o masscan
  rende quando o range é grande o bastante para justificar o motor assíncrono.

### Recuperação de falha
- Nada responde e a transmissão "terminou" cedo: provável falta de privilégio de raw
  socket ou gateway errado; confira o root e passe `--router-ip` explícito.
- Muita porta aberta aparecendo e sumindo entre execuções: `--rate` alto demais está
  causando perda de resposta; baixe a taxa e aumente o `--wait`.
- Scan batendo em IP que deveria estar de fora: revise o `--excludefile` e confirme o CIDR.

Em caso de dúvida sobre uma flag, pesquise com o nome da ferramenta e a flag em questão.

## Evidência a capturar
- Saída bruta da ferramenta junto com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de ip:porta abertos no range, registrada como assets e encaminhada para o
fingerprint de serviço nas ferramentas seguintes.
