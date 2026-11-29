---
name: pspy
description: Estrutura exata de uso do pspy (pspy64 / pspy32) para monitorar processos, cron, timers e eventos de arquivo sem privilegio de root, servido de /opt/privesc.
license: Apache-2.0
metadata:
  author: anubis
  category: post-exploitation
---

# Playbook CLI do pspy

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Depois de obter shell sem privilegio num host Linux, para observar em tempo real os
comandos, cron jobs, systemd timers e eventos de arquivo disparados por outros
usuarios (inclusive root) sem precisar ler ``/etc/crontab`` nem ter privilegio.
Complementa a skill ``linux-privesc`` na caca por cron/timer gravavel.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host ja
  comprometido precisa estar in-scope.
- Diretorio gravavel no alvo (``/tmp``, ``/dev/shm``) e o binario servido de
  ``/opt/privesc`` (``pspy64`` para 64 bits, ``pspy32`` para 32 bits).
- Tempo: pspy precisa rodar por pelo menos um ciclo completo de cron/timer para
  revelar o que executa periodicamente.

## Procedimento
Binarios servidos pelo sandbox em ``/opt/privesc``: ``pspy64`` e ``pspy32``
(estaticos, sem dependencia de libc).

Docs oficiais:
- https://github.com/DominicBreuker/pspy

Uso canonico:
```
cp /opt/privesc/pspy64 /tmp/pspy && chmod +x /tmp/pspy
/tmp/pspy                      # padrao: processos + eventos de arquivo
/tmp/pspy -pf -i 1000          # processos (-p) e eventos de arquivo (-f), a cada 1000ms
/tmp/pspy -f                   # so eventos de arquivo (inotify)
```
Flags de alto sinal:
- ``-p`` imprime eventos de processo (novos PIDs e linhas de comando)
- ``-f`` imprime eventos de arquivo (inotify) nos diretorios vigiados
- ``-i <ms>`` intervalo de scan de processos (padrao 100ms; aumente para menos ruido)
- ``-r <dirs>`` diretorios extras para vigiar com inotify
- ``-c`` imprime comandos tambem (sem truncar) e ``-d <dirs>`` ajusta a vigilancia

Leitura da saida:
- Procure linhas com ``UID=0`` (root) que aparecem de tempos em tempos: sao cron
  jobs e timers; anote o binario/script e cheque se e gravavel por voce.
- Linhas de comando com caminho relativo revelam oportunidade de PATH hijack.
- Eventos de arquivo mostram quando um processo privilegiado le/escreve algo
  gravavel.

Regras criticas de correcao:
- Deixe rodar tempo suficiente (minutos) para capturar cron de baixa frequencia;
  uma unica passada nao basta.
- Aumente ``-i`` para reduzir uso de CPU e ruido quando so interessa cron periodico.
- pspy nao escala privilegio: e so observacao; o vetor concreto (cron/script
  gravavel, PATH) e explorado pela skill ``linux-privesc``.

Recuperacao de falha:
- ``Permission denied``: copie para diretorio gravavel e ``chmod +x``.
- Arquitetura errada (``Exec format error``): use ``pspy32`` em host 32 bits.
- Sem eventos de arquivo: o kernel pode limitar inotify para nao-root; confie nos
  eventos de processo (``-p``).

Em caso de duvida, consulte web_search com:
`site:github.com DominicBreuker pspy <flag>`

## Evidência a capturar
- Saida bruta do pspy com o comando exato que a gerou,
- A linha do processo/cron de root relevante (com UID, PID e comando),
- O vetor identificado (script/cron gravavel, PATH), vinculado ao
  ``exploitation_graph``.

## Saída esperada
Inventario dos processos e tarefas periodicas de root no host, com o(s) vetor(es)
de escalada candidato(s) para a skill ``linux-privesc`` confirmar e explorar.
