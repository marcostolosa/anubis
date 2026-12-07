---
name: pspy
description: Estrutura exata de uso do pspy (pspy64 / pspy32) para monitorar processos, cron, timers e eventos de arquivo sem privilegio de root, servido de /opt/privesc.
license: Apache-2.0
metadata:
  author: anubis
  category: post-exploitation
---

# Playbook CLI do pspy

> Operacao autorizada e so. O conteudo aqui vale exclusivamente dentro do escopo e
> do RoE carregados em ``anubis.guard``. Alvo fora de escopo: encerre na hora.

## Quando usar
Depois de conseguir um shell sem privilegio num host Linux, para observar em tempo
real os comandos, cron jobs, systemd timers e eventos de arquivo disparados por
outros usuarios, root incluso, sem precisar ler ``/etc/crontab`` nem ter qualquer
privilegio. O pspy le ``/proc`` diretamente, entao enxerga processos de curta
duracao que um ``ps`` repetido deixaria passar. Complementa a skill
``linux-privesc`` na caca por cron ou timer que execute algo gravavel por voce.

E a ferramenta certa quando voce desconfia de atividade periodica mas nao tem
acesso aos arquivos de agendamento: o pspy revela o que roda e quando, deixando
voce correlacionar com o que voce controla.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host ja
  comprometido precisa estar in-scope.
- Diretorio gravavel no alvo (``/tmp``, ``/dev/shm``) e o binario servido de
  ``/opt/privesc`` (``pspy64`` para 64 bits, ``pspy32`` para 32 bits).
- Tempo: o pspy precisa rodar por pelo menos um ciclo completo de cron/timer para
  revelar o que executa periodicamente. Um job que roda de hora em hora so aparece
  se voce deixar o pspy aberto tempo suficiente para peg-lo em acao.

## Procedimento
Binarios servidos pelo sandbox em ``/opt/privesc``: ``pspy64`` e ``pspy32``
(estaticos, sem dependencia de libc, por isso rodam em quase qualquer distro).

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
- ``-p`` imprime eventos de processo (novos PIDs e as linhas de comando completas).
- ``-f`` imprime eventos de arquivo via inotify nos diretorios vigiados.
- ``-i <ms>`` intervalo de scan de processos (padrao 100ms). Diminua para pegar
  processos muito curtos; aumente para reduzir uso de CPU e ruido quando so
  interessa cron de baixa frequencia.
- ``-r <dirs>`` adiciona diretorios ao conjunto vigiado por inotify, de forma
  recursiva.
- ``-c`` imprime os comandos sem truncar; ``-d <dirs>`` define quais diretorios
  entram na vigilancia padrao.

Dica de combinacao: ``pspy64 -pf -i 1000`` costuma ser o ponto de partida
equilibrado, cobrindo processo e arquivo com intervalo que nao pesa. Se o host
estiver com CPU apertada, suba o ``-i`` para 2000 ou mais.

Leitura da saida:
- Procure linhas com ``UID=0`` (root) que reaparecem em intervalos regulares: sao
  cron jobs e timers. Anote o binario/script e cheque se voce consegue escrever
  nele ou no diretorio dele.
- Linhas de comando com caminho relativo (sem ``/`` no inicio) revelam oportunidade
  de sequestro de PATH, quando voce controla algum diretorio da variavel.
- Eventos de arquivo mostram quando um processo privilegiado le ou escreve algo que
  voce pode manipular antes dele.

Regras criticas de correcao:
- Deixe rodar tempo suficiente (minutos, as vezes mais) para capturar cron de baixa
  frequencia; uma unica passada quase nunca basta.
- Suba ``-i`` para reduzir CPU e ruido quando o foco e so o cron periodico, nao os
  processos efemeros.
- O pspy nao escala privilegio por si: ele e pura observacao. O vetor concreto
  (cron/script gravavel, PATH hijack) e explorado pela skill ``linux-privesc``.

Recuperacao de falha:
- ``Permission denied``: copie para diretorio gravavel e aplique ``chmod +x``.
- ``Exec format error``: arquitetura errada; use ``pspy32`` em host de 32 bits.
- Sem eventos de arquivo aparecendo: o kernel pode limitar inotify para nao-root;
  nesse caso confie nos eventos de processo (``-p``), que nao dependem de inotify.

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
