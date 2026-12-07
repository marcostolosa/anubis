---
name: find-vulnerabilities-in-code
description: "Descoberta de vulnerabilidades no codigo-fonte (SAST assistido): segue fonte ate sink, confirma com o contexto e elimina falso-positivo"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Find Vulnerabilities In Code

> So com autorizacao. Fora do escopo/RoE carregado em ``anubis.guard`` nada
> aqui se aplica. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Em alvo white-box com codigo-fonte na mao, quando o objetivo e achar vulnerabilidade
real e explicavel, nao despejar alerta de ferramenta. O agente le a fonte pra montar um
modelo de rotas, sinks e checagens de autorizacao, e so entao parte pra exploracao de
verdade. A saida e uma lista curta de problemas provados, e nao as centenas de
"potenciais" que um scanner de padrao cospe e que ninguem consegue triar.

## Pré-requisitos / escopo
- Codigo-fonte in-scope; sandbox com opengrep, ast-grep e tree-sitter disponiveis.

## Procedimento
O fluxo comeca num inventario amplo e vai afunilando ate os poucos candidatos que de
fato se sustentam. Quanto antes voce descartar o que nao tem caminho real, menos ruido
carrega pra frente.

1. Inventarie linguagens, frameworks e todos os pontos de entrada: rotas, handlers,
   jobs e CLI.
2. Rode o SAST, junte os candidatos e ingira tudo no dual-graph.
3. Para cada candidato, trace a fonte (input não-confiável) até o sink (query, exec,
   filesystem, template) e verifique se existe sanitização de verdade ao longo do
   caminho.
4. Derrube os falso-positivos com base no contexto (ver `source-aware-sast`) e ordene
   o que sobra por impacto.
5. Quando possível, confirme de forma dinâmica com um PoC.

### Duas coisas que melhoram muito o resultado
1. **Suba uma instancia do app junto.** Ter o codigo E o app no ar permite confirmar a
   explorabilidade contra o comportamento vivo, em vez de raciocinar so no estatico. E a
   diferenca entre "isto parece inseguro" e um finding validado de ponta a ponta. Sem
   nada rodando, deixe explicito que os findings so-estaticos estao nao confirmados.
2. **Escope a revisao.** Aponte pra subarvore de risco e diga o que importa: modelo de
   tenancy, fronteiras de confianca e quais inputs sao controlados pelo atacante sao
   coisas que o agente nao infere com seguranca sozinho, entao informe. Exemplo: "foque
   na camada de autorizacao em src/auth e em toda rota sob src/routes/admin; app
   multi-tenant, o tenant vem do JWT; sinalize qualquer query que filtra por id de
   objeto sem tambem filtrar por tenant".

### Revisando um pull request em vez do repo inteiro
Para revisão recortada por diff de um branch/PR (e para barrar merge com finding),
use `ci-security-scanning` - ela cobre o recorte por diff, o comentário no PR e o
upload de SARIF para o code scanning.

## Interpretação do resultado
Saida zero quer dizer que nada exploravel foi provado NO QUE FOI ANALISADO, nao que o
codigo esta limpo. Se a rodada esbarrou no teto de budget/turnos, confirme isso e anote
quais caminhos ficaram sem revisao, pra ninguem ler o zero como cobertura total. Antes de
reportar, abra cada finding e cheque que o PoC demonstra impacto de fato; reporte
arquivo:linha ao lado do exploit, pra correcao ficar obvia pra quem vai aplicar.

## Ferramental complementar
Isto e revisao validada por exploit, nao inventario exaustivo. Mantenha rodando em
paralelo um scanner de dependencia (SCA, `trivy`/`govulncheck`) e deteccao de segredo
(`gitleaks`/`trufflehog`) pra cobrir CVE conhecida em dependencia e credencial commitada.
Use esta skill pros bugs de logica, autorizacao e injecao que aquelas ferramentas, por
construcao, nao encontram - sao classes de problema diferentes e nenhuma cobre a outra.

## Corrigir e verificar
Entregue o resultado a `fix-vulnerabilities`: corrija a causa-raiz (o helper de
autorizacao compartilhado, nao a rota isolada) e reexecute o teste pra provar que o
exploit parou de funcionar. Corrigir o sintoma numa rota so deixa as outras abertas.

## Evidência a capturar
Cada passo precisa de evidência literal vinculada ao finding: requests e responses,
saídas de comando, o PoC. Sem evidência o item não é marcado como provado.

## Saída esperada
Findings com arquivo:linha, o caminho de fonte até sink, a severidade e a condição
exata que dispara a falha.
