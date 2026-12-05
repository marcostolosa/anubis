---
name: evidence-screenshots
description: "Captura de prints REAIS do PoC como evidencia visual do relatorio: um agente de evidencia tira o melhor screenshot do estado real que prova o achado, nunca forjado, e anexa ao finding."
license: Apache-2.0
metadata:
  author: anubis
  category: reporting
---

# Captura de evidencia por screenshot

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Mantenha isto em mente durante TODO o teste: assim que um agente encontra algo
que merece ir para o relatorio (uma vulnerabilidade confirmada, um dado exposto,
um comportamento anomalo reproduzivel), dispara-se a captura. Um agente
especializado em evidencia tira o melhor screenshot REAL do PoC para servir de
prova no report.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer captura.
- Sandbox ativo com o agent-browser (Chrome headless) disponivel.
- Achado ja reproduzido e confirmado: so se captura evidencia de algo real.

## Procedimento
A captura usa o agent-browser (ver skill ``agent-browser``) sobre o estado REAL
que prova o achado. Nunca edite, monte ou simule a tela - o print precisa mostrar
exatamente o que aconteceu no alvo.

Ordem canonica (o print vem DEPOIS de confirmar a vuln, com a request/PoC ja
feita):
- Confirme o achado primeiro: rode a request/comando do PoC no agent-browser ate
  a tela que evidencia o impacto (resposta, dado vazado, alert de XSS, painel,
  token).
- So entao capture o ESTADO ATUAL: chame `screenshot(name, finding_id)` SEM `url`,
  para tirar o print da pagina ja aberta (onde o PoC aconteceu). Passe `url`
  apenas num PoC GET simples que ainda nao foi aberto.
- Manual, se precisar: `agent-browser screenshot --full /work/evidence/<achado>.png`
  (caminho POSICIONAL, nunca `-o`; esta versao nao tem comando `viewport`).
- Em SPA/pagina dinamica, espere renderizar antes
  (`agent-browser wait --load networkidle` ou `load`, mais `wait <ms>`); sem isso
  o print sai EM BRANCO.
- Nomeie por achado e registre o comando/estado que gerou cada imagem.

### Prova NAO-WEB (terminal REAL)
Para acesso que NAO e web (RDP, SSH, SMB, banco, shell, flag, privesc), NAO fotografe o
navegador (sai BRANCO). Chame `screenshot(name, finding_id, command="<comando que prova o
acesso>")`: o comando RODA no sandbox (execucao REAL) e a saida de verdade vira o print de
uma JANELA DE TERMINAL (xterm), com o comando, a saida, o exit code e o contexto
(usuario@host, timestamp). Exemplos de comando de prova: `id`, `cat /etc/shadow | head`,
`cat ~/user.txt`, `whoami && hostname`, ou o one-liner que dispara a vuln.
NUNCA existe um campo de "texto" para a saida: a prova e SEMPRE o que o comando REALMENTE
imprimiu, jamais algo que voce digitou. Se a prova nao e real, nao ha prova.

Para o print valer sozinho no report:
- Enquadre o elemento que prova o impacto (mensagem de erro, dado vazado, alert de
  XSS, token).
- Inclua a URL/barra de endereco quando ela faz parte da prova.
- Prefira a tela minima que prova o ponto; evite ruido e dado sensivel de
  terceiro.
- Capture antes/depois quando o impacto e uma mudanca de estado.

Regras de uso:
- So print REAL do alvo in-scope; forjar evidencia e PROIBIDO. A tool nao aceita saida
  fornecida pelo agente: a prova nao-web vem SEMPRE de um comando executado de verdade.
- Oculte dado sensivel nao pertinente que vazar para o quadro.
- Correlacione cada print ao flow do Caido (skill ``caido``) e ao finding.
- Salve em ``evidence/`` do engajamento; nunca exfiltre para fora do sandbox.

## Evidência a capturar
- O(s) arquivo(s) de imagem do PoC com o comando/estado que os gerou,
- Timestamp e a URL/contexto do alvo no momento,
- Vinculo do print ao finding e ao flow do Caido no ``exploration_graph``.

## Saída esperada
Um conjunto de screenshots reais, nomeados por achado e vinculados aos findings,
prontos para entrar no relatorio como evidencia visual.
