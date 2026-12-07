---
name: counterevidence
description: Disciplina de fechamento de candidatos a vulnerabilidade - o que conta como prova de que algo é seguro, o que não conta, e por que um gap vai registrado em vez de varrido
license: Apache-2.0
metadata:
  author: anubis
  category: reporting
---

# Contraevidência e disciplina de fechamento

> Só opere sob autorização. Nada aqui tem validade fora do escopo e das RoE
> carregados em ``anubis.guard``. Alvo fora de escopo significa parar na hora.

## Quando usar
Toda vez que você tem de bater o martelo sobre o destino de um candidato a vulnerabilidade, não importa de onde ele veio: scanner, leitura de código, crawl ou faro. Esta skill governa o ato de fechar o candidato: como declarar algo seguro sem enganar a si mesmo e como deixar registrado o que ficou pendente. Ela entra em cena sempre que você está prestes a dizer "isso aqui já era" sobre uma superfície.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Provar que um bug existe é só metade do serviço. A metade mais escorregadia é decidir que um candidato *não* existe. É aí que nascem tanto os falsos positivos quanto os falsos negativos, então essa decisão exige o mesmo rigor que você aplica na confirmação, nem um grau a menos.

### Os três desfechos possíveis

Todo candidato que você abriu tem de parar em um destes três estados. Não existe um quarto, e "larguei de lado" não é desfecho.

**`confirmed`** - há um PoC que roda, ou, em white-box, o encadeamento completo source → control → sink → impact somado à prova de que o caminho é alcançável. Vira relatório de vulnerabilidade.

**`ruled_out`** - você consegue apontar o **controle exato** que mata o problema, num ponto exato, e confirmou que esse controle executa no caminho do atacante. O teste prático é brutal: complete esta frase com detalhe concreto, sem reticências, sem mão na cabeça: *"É seguro porque `<controle>` em `<arquivo:linha ou comportamento observado>` `<faz o quê>` antes de `<sink>`, em todo caminho alcançável por um atacante."* Se você não consegue fechar essa frase com fatos, não é `ruled_out`, ponto.

**`open_proof_gap`** - o candidato segue plausível, você não o confirmou e também não achou controle que o derrube. Isto
{% if coverage_tools %}
é um resultado legítimo. Registre com
`record_coverage(outcome="needs_follow_up")`, carregue em
{% else %}
é um resultado legítimo. Carregue em
{% endif %}
`agent_finish(open_items=[...])` e espelhe isso em `counterevidence` /
`confidence_rationale` caso protocole um relatório vizinho. Jamais promova
para `ruled_out` só para zerar a lista de pendências.

O vacilo que esses três estados existem para impedir é o clássico: o agente lê o código, fica em dúvida e fecha o candidato na surdina. Isso é `open_proof_gap` fantasiado de `ruled_out`, e é por essa fresta que a vulnerabilidade de verdade passa reto pela triagem. Dúvida não é segurança; dúvida é proof gap até prova em contrário.

### Motivos que parecem fechar, mas não fecham

Os itens abaixo são as desculpas que mais aparecem na hora de abandonar um candidato. Nenhuma delas, sozinha, serve de contraevidência.

**Confiar na reputação de uma lib ou helper.** "Usa um sanitizer famoso", "o framework escapa", "o ORM resolve" não provam nada. Você tem de confirmar *aquela* chamada, com *aqueles* argumentos, naquele contexto. Escaper é sensível a contexto: escaper de HTML é inerte em contexto JS ou de atributo, quoter de identificador SQL não quota valor, e joiner de path não é checagem de contenção. A fama da biblioteca não cobre o uso errado dela.

**Controle que protege outra rota.** Middleware, decorator ou guard na rota comum não cobre a rota irmã, o chamador interno, o job assíncrono ou em lote, nem o alias de admin que desemboca no mesmo sink. Verifique o caminho concreto, aquele que o atacante percorre, não o que o diagrama sugere.

**Controle que roda fora de hora.** Validação *antes* de um redirect, canonicalização *depois* de o path já ter sido materializado, checagem de contenção *depois* da extração, verificação de posse *depois* de o objeto já ter sido buscado e devolvido: tudo isso é bug de ordem, não é controle. Prove que o controle age antes do efeito perigoso, não depois dele.

**Controle que pode falhar aberto.** Hardening dentro de `try`/`except` que engole o erro, feature de parser que o chamador sobrescreve, factory ou config injetada pelo chamador, allow-list vazia por default: cada um desses deixa o candidato de pé. Controle que, ao dar ruim, libera em vez de barrar, não é controle.

**Um irmão seguro.** Um call site bem protegido não diz absolutamente nada sobre os outros call sites do mesmo helper. Nunca deixe uma instância segura fechar uma vulnerável, e nunca funda várias instâncias num só candidato só porque dividem causa raiz. Cada instância alcançável vive ou morre por conta própria.

**Falta de informação.** "Não achei o chamador", "não sei se está em produção", "não sei se a rota está exposta", "não consegui subir o serviço": tudo isso é `open_proof_gap`, não é prova de segurança. Evidência ausente é evidência ausente, nunca evidência de ausência.

**Dificuldade operacional.** "O build quebrou", "falta credencial", "o service mesh caiu" justificam registrar um proof gap e tocar para o próximo candidato, não marcar como limpo. Não deixe um ambiente chato comer o budget que os candidatos irmãos ainda precisam.

**Depender de configuração do operador.** "Dá pra configurar um filtro", "é feature documentada", "vem desligado por default" não são controles. O que vale é o que foi entregue e o que é alcançável no estado de fábrica.

**Ser interno.** Internal-only, admin-only ou authenticated-only derruba a severidade, não anula o finding. Rebaixe; nunca apague.

{% if coverage_tools %}
### Deixando o fechamento por escrito

Fechamento que não é registrado não existe. Cada superfície que você avaliou ganha uma entrada em `record_coverage`:

- `confirmed` → outcome `reported`, depois que o relatório estiver protocolado.
- `ruled_out` → outcome `ruled_out`, com o controle nomeado em
  `evidence`. Sem nome de controle, não é `ruled_out`.
- `open_proof_gap` → outcome `needs_follow_up`, com o gap descrito em
  `evidence`.
- Varrido a fundo sem nada relevante → `no_issue_found`.
- Risco que simplesmente não se aplica a essa superfície → `not_applicable`, com o
  motivo.

Um scan que só anota findings nunca consegue contar ao leitor o que foi revisado e liberado; aí toda área limpa fica indistinguível de uma área em que ninguém pôs o olho.

O ledger é compartilhado por todos os agentes, então fechamento não é lápide. Uma superfície que alguém deixou em `needs_follow_up` é um convite aberto: se agora você tem a credencial, o serviço de pé ou a prova de alcançabilidade que faltavam, atualize a entrada com `update_coverage` em vez de abrir uma paralela. Vale o inverso também: um `ruled_out` cujo controle nomeado não cobre o caminho que você acabou de descobrir volta para `reported` ou `needs_follow_up`, com o que mudou anotado em `evidence`. O estado antigo fica no histórico, então consertar o registro sai de graça e manter o erro custa um finding.

{% endif %}
### O que realmente descarta um candidato

- Você disparou o ataque, ele falhou de forma demonstrável, e você entende *o motivo* da falha (não só que voltou um 403).
- Você aponta o controle, num ponto, e mostra que ele roda em todo caminho alcançável até o sink, antes do efeito, sem ramo fail-open.
- O sink não é perigoso neste contexto, e você explica o que o torna inofensivo.
- A entrada não é controlada pelo atacante, e você rastreou até uma origem confiável em vez de presumir que ela é confiável.

Um controle negativo deixa o `ruled_out` muito mais firme: dispare o payload que *deveria* funcionar se o bug fosse real e mostre que ele é bloqueado, enquanto uma variante benigna passa. Isso separa "o controle funciona" de "o endpoint está quebrado ou inalcançável por outro motivo qualquer". Sem o controle negativo, você não sabe qual dos dois está vendo.

### A passada obrigatória antes de protocolar

Rode isto em todo finding antes de abrir relatório:

1. **Defenda o outro lado.** Gaste esforço de verdade montando o argumento de que isto *não* é explorável, ou de que é menos grave do que parece. Procure o guard que você pode ter pulado, o contexto de deploy que restringe, a precondição que você assumiu de bandeja.
2. **Anote o resultado** em `counterevidence`. Achou uma restrição real? Diga qual é e por que ela não anula o finding. Não achou nada mesmo? Liste o que você checou ("nenhuma validação de entrada, WAF ou checagem de autorização neste caminho; testado autenticado e não autenticado") em vez de só escrever "nenhuma". "Nenhuma" sem lista é o mesmo que "não olhei".
3. **Calibre `confidence` sem inflar.** PoC rodando contra alvo vivo é `high`. Rastro estático completo que você não executou é, no máximo, `medium`, e o `confidence_rationale` tem de nomear o gap. Um `medium` preciso serve muito mais ao leitor do que um `high` que não sobrevive à primeira triagem.
4. **Registre o que mudaria a severidade** em `severity_change_conditions`: a evidência concreta que sobe ou desce o rating (ex.: "confirmar que esta rota recebe tráfego de internet não autenticado elevaria para critical").

### Reportando algo não confirmado

O padrão é prova dinâmica. Mas quando você tem o encadeamento completo source → control → sink → impact e a reprodução em runtime está genuinamente fora de alcance (sem credencial, serviço interno indisponível, build que não roda no sandbox), um finding só estático ainda é reportável, em `confidence: medium` ou `low`, com a prova de runtime que falta nomeada de forma explícita no `confidence_rationale`. O leitor tem o direito de saber exatamente o que você provou no papel e o que ficou faltando confirmar na prática.

O que **não** passa: hit de scanner sem rastro, a alegação de que "esse padrão costuma ser perigoso", ou um finding em que você nunca identificou a entrada controlada pelo atacante. Isso não são proof gaps, são não-findings.

Na dúvida sobre se um candidato passa na régua: passa se você consegue nomear a entrada, o caminho, o controle ausente ou quebrado e o efeito. Não passa se qualquer um desses quatro for chute.

## Evidência a capturar
- Cálculo do score com a justificativa de cada métrica,
- Evidência vinculada de cada finding citado,
- Trilha de decisão (o que foi descartado e por quê).

## Saída esperada
Relatório consolidado com findings deduplicados, score calibrado e export SARIF/MD/JSON/CSV/PDF.
