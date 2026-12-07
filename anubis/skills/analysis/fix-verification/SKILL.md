---
name: fix-verification
description: Como comprovar que um patch de segurança fecha mesmo a brecha antes de entregá-lo - a ordem de julgamento, o que reprova um fix de cara, e quando recuar para remediação em prosa
license: Apache-2.0
metadata:
  author: anubis
  category: reporting
---

# Verificação de fix

> Só opere sob autorização. Nada aqui tem validade fora do escopo e das RoE
> carregados em ``anubis.guard``. Alvo fora de escopo significa parar na hora.

## Quando usar
Toda vez que você anexa um bloco `fix_after` a um local de código. Essa sugestão é aplicável com um clique pelo revisor, ou seja, ela entra no repositório dele do jeito que você deixou. Por isso precisa estar verificada antes de sair da sua mão.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Um `fix_before` / `fix_after` não é comentário de code review: é um patch que o revisor aplica com um clique e commita no repositório dele. Fix não verificado é pior que fix nenhum, porque transfere a sua dúvida para o merge dele, com o seu nome embaixo. Esta skill cobre tudo que precisa estar comprovado antes de você entregar esse patch.

### A ordem em que você julga

1. O estado atual está classificado certo: vulnerável, já seguro, ou não provado.
2. O fix fecha por completo a fronteira de segurança que estava rompida.
3. O comportamento legítimo e a compatibilidade seguem intactos.
4. As checagens relevantes do repositório passam.
5. A mudança respeita as convenções do próprio repositório.
6. O patch contém só o que os pontos 1-5 exigem, nada além.

**Nunca sacrifique uma propriedade mais alta por uma mais baixa.** Um patch menor, mais limpo e mais idiomático que deixa a fronteira aberta é um patch reprovado, não importa quão bonito ele ficou. "Mínimo" quer dizer *a menor mudança nativa do repositório que satisfaz tudo acima dela*, não o menor número de linhas no diff.

### Antes de encostar no código

Estabeleça a partir do código, não de suposição:

- O caminho source → sink, ou o controle específico que está quebrado.
- A entrada controlada pelo atacante e as precondições dela.
- **A invariante de segurança**, em uma frase. "Só o tenant dono lê este registro." "O path extraído tem de ficar dentro do diretório de destino." Se você não consegue enunciar a invariante, não tem como dizer se o patch a impõe, você está consertando no escuro.
- O ponto mais estreito onde essa invariante pode ser imposta.
- O comportamento legítimo, as APIs públicas e a semântica de erro que têm de sobreviver ao patch.
- Os helpers e precedentes que o repositório já oferece para esse tipo de controle. Prefira o validador que já existe no codebase a inventar um do zero: o que já está lá é testado, revisado e idiomático.

### Os portões, nesta ordem

Rode em sequência. Reprovar em qualquer portão invalida o fix: ou você conserta o patch, ou retira. Não compense um portão falho encolhendo o diff nem engordando o texto da remediação.

**1. Aplicabilidade.** Leia o diff final. Garanta que não entrou nada estranho ao finding, que `fix_before` ainda bate com o arquivo caractere a caractere e que `start_line`/`end_line` cobrem exatamente essas linhas. Rode a checagem mais estreita disponível (sintaxe, import, tipo). Um patch que nem aplica limpo já morre aqui.

**2. Fechamento de segurança.** Rode de novo o PoC original contra o código corrigido. Se não puder executá-lo, refaça o rastro source → control → sink pelo código *já corrigido* e aponte com precisão qual passo falha agora e por quê. "O fix adiciona validação" não é fechamento; "o fix rejeita `../` antes de o path chegar ao `open()`, e `open()` é o único sink deste caminho" é.

**3. Caça a bypass.** Releia finding e diff *sem* se apoiar no raciocínio que gerou o patch: você está atrás justamente do que esse raciocínio não enxergou. Siga os ramos alterados a partir dos chamadores diretos. Cheque sinks equivalentes e call sites irmãos do mesmo helper. Tente no mínimo uma classe diferente de entrada maliciosa: outro encoding, outro content type, null byte, homoglyph unicode, payload aninhado ou dobrado, outro verbo HTTP. Um controle que pega só o seu único payload não fechou a fronteira, só aparou a ponta que você já conhecia.

**4. Comportamento preservado.** Exercite o caso legítimo pela mesma fronteira. Confirme que APIs, semântica de erro e restrições de compatibilidade anotadas seguem valendo. Fix que quebra a feature é fix que vai ser revertido, e quando ele é revertido a vulnerabilidade volta junto.

**5. Checagens do repositório.** Rode os testes focados nas linhas alteradas, depois os testes do pacote dono, depois formatter, linter e type checker aplicáveis, sempre com os comandos do próprio repositório. Onde der, confirme que a checagem **falharia se a parte de segurança fosse removida**. Teste que passa com e sem o patch não prova nada, ele só dá uma falsa sensação de cobertura.

### O que reprova um fix

- Fecha o seu payload específico, mas não a classe de entrada.
- Sanitiza na camada errada, depois de o valor já ter sido usado, ou num helper que outros chamadores contornam.
- Depende de o chamador passar a flag certa, ou de uma config que o operador precisa ligar na mão.
- Falha aberto: a checagem nova fica num `try`/`except` que engole o erro, ou devolve "permitido" quando dá problema.
- Enfraquece autenticação, autorização, isolamento de tenant, validação, sandbox ou logging para fazer outra coisa passar. Isso nunca.
- Aceita, trunca ou reinterpreta estado inseguro em silêncio em vez de rejeitar.
- Carrega junto refactor alheio, findings irmãos ou redesenho de arquitetura.

### Quando retirar o fix

Não passar nos portões é um desfecho legítimo: diga isso em vez de chutar um patch pela metade. Tire o `fix_after` do local, deixe-o informativo e ponha a remediação em prosa em `remediation_steps`. Em `fix_verification`, declare exatamente qual portão você não limpou e o que faltou: o comando que falhou, o serviço que não subiu, a decisão que depende de um humano.

Retire e explique quando:

- O fix completo depende de uma decisão de produto ou de compatibilidade de API pública ainda em aberto.
- A invariante só se impõe com mudanças entre subsistemas que você não consegue validar.
- Você não estabeleceu que o caminho vulnerável é real no checkout atual. Não patcheie uma fraqueza vizinha como prêmio de consolação, nem acrescente defesa em profundidade especulativa a um caminho que você nunca provou alcançável.

### O registro

Tudo acima entra em `fix_verification`, obrigatório sempre que algum local carregue `fix_after`. Escreva os comandos de verdade e os resultados deles, agrupados por portão, e marque como gap explícito todo portão sobre o qual você só raciocinou sem executar. Não esconda proof gaps: um revisor que sabe que o portão 5 foi pulado consegue rodá-lo por conta própria; um revisor a quem você disse que passou, não vai rodar, e vai mergear confiando numa checagem que nunca aconteceu.

## Evidência a capturar
- Cálculo do score com a justificativa de cada métrica,
- Evidência vinculada de cada finding citado,
- Trilha de decisão (o que foi descartado e por quê).

## Saída esperada
Relatório consolidado com findings deduplicados, score calibrado e export SARIF/MD/JSON/CSV/PDF.
