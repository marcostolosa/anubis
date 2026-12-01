---
name: sandbox-ops
description: "Higiene de processo e job em background no sandbox: subir e PARAR brute/fuzz/oast/sniffer sem matar o proprio shell. Corrige o erro recorrente de 'pkill -f <padrao>' que casa com o comando atual e derruba a propria sessao (SIGTERM/exit 143). Carregue antes de rodar qualquer job longo."
license: Apache-2.0
metadata:
  author: anubis
  category: operations
---

# Higiene de processos no sandbox

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sempre que for rodar ou parar um processo em background no sandbox: brute/spray,
fuzzing, `interactsh-client` (OAST), sniffer, oraculo paralelo, qualquer job longo.

## Pré-requisitos / escopo
- Sandbox ativo. Nao ha pre-requisito de rede: isto e disciplina operacional de
  processo, nao uma ferramenta.
- Vale para qualquer agente que suba job em background (exploit, brute, fuzzing).

## Procedimento

### O erro a NUNCA repetir
`pkill -f <padrao>` e `killall` casam com a **propria linha de comando** do shell
que os executa. Se o padrao aparece no seu comando atual (ex.: `pkill -f bf.py`
dentro de um bloco que contem a string `bf.py`, ou `pkill -f hydra` logo apos
montar o comando do hydra), o sinal volta para o seu shell: ele morre com
**exit 143 (SIGTERM)** e TODO o resto do comando (inclusive o heredoc que vinha
depois) nao roda. Ja aconteceu dezenas de vezes nos scans e sempre custa a tarefa
inteira. O padrao casa a si mesmo - esse e o bug.

### Padrao correto: um job longo = um PID file
Suba o job guardando o PID, e pare SEMPRE por PID, nunca por padrao de nome:
```
nohup <comando-longo> > job.log 2>&1 &
echo $! > job.pid                 # guarda o PID exato deste job
# ... monitore job.log ...
kill "$(cat job.pid)" 2>/dev/null ; sleep 1    # para por PID, deterministico
pgrep -F job.pid >/dev/null && kill -9 "$(cat job.pid)"   # so se teimar
```

### Matar por nome (ultimo caso)
Se REALMENTE precisar matar por nome, sem PID file, proteja-se de casar a si mesmo:
```
pgrep -af hydra                   # veja o que vai morrer ANTES
kill $(pgrep -f '[h]ydra')        # a classe [h] impede o padrao de casar a si proprio
```
A tecnica do colchete (`[h]ydra`) faz o padrao nao bater no proprio `grep`/shell.

### Regras
- NUNCA `pkill -f`/`killall` com uma string que esta no seu comando atual.
- Todo job em background sobe com `nohup ... &` + `echo $! > job.pid` e morre por `kill "$(cat job.pid)"`.
- Separe "parar job" de "iniciar o proximo": sao comandos diferentes. Nao mate um
  job e abra um heredoc novo no MESMO comando - se o kill derrubar o shell, o
  heredoc se perde.
- Confirme com `ps`/`pgrep` que o processo parou antes de seguir.
- Em brute/spray, PARAR limpo e parte do ataque controlado (evita processo zumbi e
  saturacao de PID no container).

## Evidência a capturar
Nao ha finding aqui: e disciplina operacional. Garanta que logs de job
(`job.log`) com a saida relevante sejam preservados antes de matar o processo.

## Saída esperada
Jobs em background iniciados e encerrados de forma deterministica, sem sessao
derrubada por auto-pkill e sem processo orfao no sandbox.
