---
name: evidence-screenshots
description: "Captura de prints REAIS do PoC como evidência visual do relatório: um agente de evidência tira o melhor screenshot do estado real que prova o achado, nunca forjado, e anexa ao finding."
license: Apache-2.0
metadata:
  author: anubis
  category: reporting
---

# Captura de evidência por screenshot

> Só opere sob autorização. Nada aqui tem validade fora do escopo e das RoE
> carregados em ``anubis.guard``. Alvo fora de escopo significa parar na hora.

## Quando usar
Mantenha isto no radar durante TODO o teste: no instante em que um agente topa com
algo digno de ir para o relatório (uma vulnerabilidade confirmada, um dado exposto,
um comportamento anômalo reproduzível), a captura é disparada. Um agente
especializado em evidência tira o melhor screenshot REAL do PoC para servir de
prova no report. A regra é capturar enquanto o estado que prova o achado ainda
está vivo na tela, porque refazer depois custa tempo e nem sempre reproduz igual.

## Regra dura: print só com SINAL de segurança
Um screenshot só existe para carregar sinal de segurança: prova de vuln ou
descoberta útil ao operador. Se a tela não mostra nada que importe pro
engajamento, não vira print. Print sem sinal é ruído, polui o relatório e queima
a atenção do operador no que não interessa.

Vale printar - (a) PROVA de vuln confirmada:
- **RCE:** print do ponto de injeção (o terminal/navegador onde o comando entrou) E
  da shell aberta com comandos de identificação do host rodados de verdade
  (`id`, `whoami`, `hostname`, `uname -a`, leitura da flag). Mais o script/PoC que
  dispara.
- **XSS:** print do payload DISPARADO no navegador (o `alert`/execução visível na
  página do alvo), mais o script de PoC que o aciona.
- **Dado exposto / IDOR / auth bypass:** print do dado de terceiro ou do recurso
  acessado sem permissão, com a URL/contexto que prova o acesso indevido.

Vale printar - (b) DESCOBERTA útil pro operador (mesmo sem exploit fechado ainda):
- **Directory listing exposto, backup/arquivo sensível listado, repo .git aberto.**
- **Painel de admin/login ou console interessante** que amplia a superfície.
- **Erro revelador:** stacktrace, caminho interno, versão de software, debug ligado.
- **Banner/tecnologia** que muda o plano de ataque. Esses ajudam o operador a
  entender o alvo e decidir o próximo passo.

NÃO printe tela sem sinal nenhum: homepage comum e vazia, página em branco, "andamento".
Printar recon ou homepage só vale quando ela revela algo (ex.: o directory listing),
nunca por gastar print à toa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer captura.
- Sandbox ativo com o agent-browser (Chrome headless) disponível.
- Achado já reproduzido e confirmado: só se captura evidência de algo real.

## Procedimento
A captura usa o agent-browser (ver skill ``agent-browser``) sobre o estado REAL
que prova o achado. Nunca edite, monte ou simule a tela: o print tem de mostrar
exatamente o que aconteceu no alvo, sem retoque.

Ordem canônica (o print vem DEPOIS de confirmar a vuln, com a request/PoC já
feita):
- Confirme o achado primeiro: rode a request/comando do PoC no agent-browser até
  a tela que evidencia o impacto (resposta, dado vazado, alert de XSS, painel,
  token).
- Só então capture o ESTADO ATUAL: chame `screenshot(name, finding_id)` SEM `url`,
  para tirar o print da página já aberta (onde o PoC aconteceu). Passe `url`
  apenas num PoC GET simples que ainda não foi aberto.
- Manual, se precisar: `agent-browser screenshot --full /work/evidence/<achado>.png`
  (caminho POSICIONAL, nunca `-o`; esta versão não tem comando `viewport`).
- Em SPA/página dinâmica, espere renderizar antes
  (`agent-browser wait --load networkidle` ou `load`, mais `wait <ms>`); sem isso
  o print sai EM BRANCO.
- Nomeie por achado e registre o comando/estado que gerou cada imagem.

### Prova NÃO-WEB (terminal REAL)
Para acesso que NÃO é web (RDP, SSH, SMB, banco, shell, flag, privesc), NÃO fotografe o
navegador (sai BRANCO). Chame `screenshot(name, finding_id, command="<comando que prova o
acesso>")`: o comando RODA no sandbox (execução REAL) e a saída de verdade vira o print de
uma JANELA DE TERMINAL (xterm), com o comando, a saída, o exit code e o contexto
(usuario@host, timestamp). Exemplos de comando de prova: `id`, `cat /etc/shadow | head`,
`cat ~/user.txt`, `whoami && hostname`, ou o one-liner que dispara a vuln.
NUNCA existe um campo de "texto" para a saída: a prova é SEMPRE o que o comando REALMENTE
imprimiu, jamais algo que você digitou. Se a prova não é real, não há prova.

Para o print valer sozinho no report:
- Enquadre o elemento que prova o impacto (mensagem de erro, dado vazado, alert de
  XSS, token).
- Inclua a URL/barra de endereço quando ela faz parte da prova.
- Prefira a tela mínima que prova o ponto; evite ruído e dado sensível de
  terceiro.
- Capture antes/depois quando o impacto é uma mudança de estado.

Regras de uso:
- Só print REAL do alvo in-scope; forjar evidência é PROIBIDO. A tool não aceita saída
  fornecida pelo agente: a prova não-web vem SEMPRE de um comando executado de verdade.
- Oculte dado sensível não pertinente que vazar para o quadro.
- Correlacione cada print ao flow do Caido (skill ``caido``) e ao finding.
- Salve em ``evidence/`` do engajamento; nunca exfiltre para fora do sandbox.

## Evidência a capturar
- O(s) arquivo(s) de imagem do PoC com o comando/estado que os gerou,
- Timestamp e a URL/contexto do alvo no momento,
- Vínculo do print ao finding e ao flow do Caido no ``exploration_graph``.

## Saída esperada
Um conjunto de screenshots reais, nomeados por achado e vinculados aos findings,
prontos para entrar no relatório como evidência visual.
