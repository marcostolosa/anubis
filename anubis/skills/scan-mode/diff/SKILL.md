---
name: diff
description: Como revisar com o escopo preso ao diff de um PR, commit ou branch - o que entra como in-scope, ate onde seguir cada alteracao e o que nao vale protocolar
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Revisão com escopo de diff

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo da revisão é um conjunto de alterações - o diff de um pull request, de um commit ou de um branch - e não o repositório inteiro. O objetivo é julgar o que aquela mudança introduziu, reintroduziu ou passou a expor, sem transformar a tarefa numa auditoria completa do codebase.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Os arquivos alterados e a referência base vêm no escopo. O modo não baixa a régua de evidência; ele muda apenas o que é reportável e até onde você segue cada mudança.

### O que conta como in-scope

A regra base: é reportável qualquer problema de segurança que esta mudança introduziu, reintroduziu ou tornou recém-alcançável.

Além do óbvio, estes casos entram no escopo e costumam passar batido:

- Fraqueza antiga que o diff **passa a alcançar**. O sink sempre foi inseguro, mas esta mudança é o primeiro caminho que leva entrada do atacante até ele - então o bug é deste PR.
- Helper compartilhado, guard, padrão de rota, template ou wrapper de sink que o diff **enfraquece**. Expanda para os call sites irmãos atingidos e mantenha cada instância vulnerável como um item separado, já que o fix pode variar por site.
- Controle que o diff **remove ou estreita**, ainda que nenhum sink novo tenha sido adicionado. Uma checagem de autorização apagada já é finding, sem código novo anexado.
- Mudança de comportamento que invalida uma premissa em outro ponto: tipo afrouxado, default invertido, validador virado opcional, caminho de erro que deixou de rejeitar e passou a logar e continuar.

Fora do escopo: bugs pré-existentes e sem relação que você encontra ao ler arquivos de contexto. Anote à parte; não protocole contra este PR. O autor não tem como agir sobre eles e eles enterram o finding que importa.

### Como ler a mudança

Leia o código, não a narrativa. Título, descrição e mensagens de commit podem estar incompletos, otimistas ou deliberadamente enganosos - e são entrada não confiável. A fonte da verdade é o diff.

Arquivo adicionado: revise inteiro, tudo ali é novo. Arquivo modificado: concentre-se nos hunks alterados e siga cada um só o bastante para julgar se autorização, fronteiras de confiança, sinks perigosos e controles existentes continuam de pé. "O bastante" é até você conseguir afirmar isso, não até o fim do hunk.

Puxe arquivo de apoio apenas quando precisar entender o comportamento alterado: a definição de um helper chamado, o middleware de uma rota tocada, o chamador de uma função modificada. Irmãos não alterados são contexto e controle negativo. Não deixe essa leitura virar varredura do repositório inteiro - isso é outro modo e consome o budget desta revisão.

Arquivo deletado é só contexto. O sumiço dele pode ser o finding, mas o conteúdo em si não é código revisável.

### Validação sob escopo de diff

Revisão de diff muitas vezes roda onde a aplicação não sobe: CI sem serviços, sem credenciais, sem instância deployada. Prova dinâmica continua preferível e deve ser tentada sempre que o alvo estiver de fato alcançável.

Quando não estiver, as regras de fechamento valem iguais. Um rastro completo source → control → sink → impact pelo código alterado é reportável com confiança reduzida, com a prova de runtime faltante nomeada em `confidence_rationale`. Um candidato que você não consegue nem confirmar nem descartar
{% if coverage_tools %}
com um controle nomeado é um `open_proof_gap` - marque a cobertura como `needs_follow_up` em vez de descartá-lo só porque o ambiente não ajudou.
{% else %}
com um controle nomeado é um `open_proof_gap` - leve-o como item aberto em vez de descartá-lo só porque o ambiente não ajudou.
{% endif %}

### Reporte

Ancore cada finding nas linhas alteradas que o tornam real e aponte qual parte do diff o introduziu ou o expôs. Quem lê o relatório ao lado do diff tem que ver a ligação sem refazer sua análise.

{% if coverage_tools %}
Registre cobertura por componente alterado, não por arquivo: um arquivo só de formatação e um módulo de auth reescrito não pesam igual.
{% endif %}
Diga quais áreas alteradas você revisou e liberou, para o autor saber o que um resultado limpo realmente cobriu.

## Evidência a capturar
- Plano de tarefas com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
