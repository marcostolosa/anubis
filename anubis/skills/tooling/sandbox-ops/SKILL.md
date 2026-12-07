---
name: sandbox-ops
description: "Higiene de processo e de job em background no sandbox: subir e PARAR brute/fuzz/oast/sniffer sem derrubar o proprio shell. Corrige o erro recorrente de 'pkill -f <padrao>' que casa com o comando atual e mata a propria sessao (SIGTERM/exit 143). Carregue antes de rodar qualquer job longo."
license: Apache-2.0
metadata:
  author: anubis
  category: operations
---

# Higiene de processos no sandbox

> Uso autorizado apenas. O que está aqui só vale dentro do escopo/RoE carregados
> em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Toda vez que for subir ou parar processo em background no sandbox: brute/spray,
fuzzing, `interactsh-client` (OAST), sniffer, oráculo paralelo, qualquer job que
dure mais que o comando atual. Carregue antes de disparar o primeiro job longo, não
depois de ter derrubado a sessão tentando matá-lo.

## Pré-requisitos / escopo
- Sandbox de pé. Não há pré-requisito de rede: isto é disciplina operacional de
  processo, não uma ferramenta de ataque.
- Vale para qualquer agente que suba job em background (exploit, brute, fuzzing,
  OAST). Vários agentes dividem o mesmo container, então processo zumbi e mata-tudo
  cego afetam o trabalho dos outros, não só o seu.

## Procedimento

### O erro a NUNCA repetir
`pkill -f <padrao>` e `killall` casam com a **própria linha de comando** do shell
que os executa. Se o padrão aparece no seu comando atual (ex.: `pkill -f bf.py`
dentro de um bloco que contém a string `bf.py`, ou `pkill -f hydra` logo depois de
montar o comando do hydra), o sinal volta para o seu shell: ele morre com
**exit 143 (SIGTERM)** e TODO o resto do comando (inclusive o heredoc que vinha
depois) não roda. Isso já aconteceu dezenas de vezes nos scans e sempre custa a
tarefa inteira. O padrão casa a si mesmo: esse é o bug, e ele é silencioso, porque
o processo que você queria matar às vezes nem existia.

### Padrão correto: um job longo = um PID file
Suba o job guardando o PID e pare SEMPRE por PID, nunca por padrão de nome:
```
nohup <comando-longo> > job.log 2>&1 &
echo $! > job.pid                 # guarda o PID exato deste job
# ... monitore job.log ...
kill "$(cat job.pid)" 2>/dev/null ; sleep 1    # para por PID, deterministico
pgrep -F job.pid >/dev/null && kill -9 "$(cat job.pid)"   # só se teimar
```
`$!` é o PID do último processo mandado para background: capture-o na MESMA linha
do `nohup ... &`, porque qualquer comando depois sobrescreve o `$!`. O `kill` por
PID atinge exatamente aquele processo e nada mais, então ele nunca volta contra o
seu shell. O `2>/dev/null` engole o erro de "processo já morto"; o `kill -9` por
PID só entra se o TERM educado não resolveu.

### Matar por nome (último caso)
Se REALMENTE precisar matar por nome, sem PID file, proteja-se de casar a si mesmo:
```
pgrep -af hydra                   # veja o que vai morrer ANTES
kill $(pgrep -f '[h]ydra')        # a classe [h] impede o padrão de casar a si próprio
```
A técnica do colchete (`[h]ydra`) funciona porque `[h]ydra` é um padrão de regex
que casa a string literal `hydra`, mas a própria linha do comando contém `[h]ydra`,
que não casa consigo mesma. Rode o `pgrep -af` primeiro, sempre: você confirma
exatamente quais PIDs vão morrer antes de mandar o sinal, em vez de matar às cegas.

### Regras
- NUNCA use `pkill -f`/`killall` com uma string que está no seu comando atual.
- Todo job em background sobe com `nohup ... &` + `echo $! > job.pid` e morre por
  `kill "$(cat job.pid)"`.
- Separe "parar job" de "iniciar o próximo": são comandos diferentes. Não mate um
  job e abra um heredoc novo no MESMO comando: se o kill derrubar o shell, o heredoc
  se perde junto.
- Confirme com `ps`/`pgrep` que o processo parou antes de seguir. Não presuma que o
  kill funcionou; processo zumbi continua consumindo PID e memória.
- Em brute/spray, PARAR limpo faz parte do ataque controlado: evita processo órfão
  e saturação de PID no container, que degrada o trabalho de todos os agentes.

### Processo longo vs batch (detach)
Decida o modo antes de disparar:
- **Longo (daemon, servidor, monitor):** detach, com timeout largo. O processo
  sobrevive ao timeout e roda independente (ex.: `msfrpcd`, `nc -l`,
  `python -m http.server`, `tcpdump`, `interactsh-client`). Use o padrão do PID
  file acima, porque você vai querer pará-lo mais tarde de forma determinística.
- **Batch (scanner, exploit, cliente):** sem detach, com timeout previsto para
  concluir (ex.: `nmap`, `gobuster`, `curl`, `msfconsole -q -x "...; exit"`). O
  comando falha se o timeout for curto demais; dimensione o timeout pelo tamanho do
  trabalho (uma varredura `nmap` completa demora bem mais que um `curl`).
- Lembre: o diretório NÃO persiste entre comandos. Mude de diretório explicitamente
  a cada comando e use caminho absoluto para arquivo (log, PID file, saída).
  Minimize a saída com `-q` quando a ferramenta oferecer, para não entupir o log.

### Disciplina de argumento de CLI
Erro recorrente de agente com ferramenta de linha de comando, e como evitar:
- **Flag alucinada.** Verifique sintaxe incerta com `<ferramenta> -h`/`--help`
  antes do primeiro uso, e de novo depois de qualquer falha que cheire a sintaxe
  memorizada desatualizada (flag renomeada, default mudado, versão instalada
  diferente da que você lembra).
- **Flag copiada entre ferramentas.** A mesma letra significa coisa diferente em
  cada ferramenta (`-p` é porta no nmap, senha no hydra, proxy em outra). Nunca
  copie flag de uma para outra, e nunca invente flag de saída (`-o`, `-c`) que o
  `--help` da ferramenta-alvo não documenta.
- **Saída.** Para salvar, filtrar ou descartar, use redirecionamento do shell
  (`> resultado.txt`, `> /dev/null`, `2>&1`) ou a opção de log documentada, não um
  flag chutado.
- **Saída legível por máquina.** Quando a saída vai ser parseada ou encadeada, peça
  o formato estruturado explícito (nmap `-oX`/`-oG`, ou `-json`/`-jsonl` que muitos
  scanners expõem) em vez de parsear o texto livre, que muda entre versões e quebra
  o parser.
- **Quoting de payload.** Quote ou escape string de payload com metacaractere de
  shell (`;`, `|`, `&`, `$`, aspas, crase, `*`/`?`): senão o shell, não a
  ferramenta, interpreta, o que corrompe payload de XSS/SQLi e URL com query
  string. Prefira aspas simples para payload literal; use heredoc com delimitador
  entre aspas (`<<'EOF'`) quando o payload tem muitas aspas.
- **Repetição.** No máximo umas três tentativas idênticas; então mude a abordagem
  ou a ferramenta (ver `agent-memory`). Se o gerenciador de pacote falhar, troque
  por alternativa equivalente em vez de insistir no mesmo erro.

## Evidência a capturar
Não há finding aqui: é disciplina operacional. Garanta que o log do job
(`job.log`), com a saída relevante, seja preservado ANTES de matar o processo:
quem mata primeiro e lê depois perde a prova. Quando o job gera artefato próprio
(saída `-oX` do nmap, HAR, hash capturado), confirme que ele foi gravado em caminho
absoluto antes do kill.

## Saída esperada
Jobs em background iniciados e encerrados de forma determinística, parando por PID,
sem sessão derrubada por auto-pkill e sem processo órfão consumindo recurso do
container.
