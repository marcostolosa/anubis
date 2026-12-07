---
name: npx-confusion
description: "Confusao de identidade de pacote e de executavel em npx, npm exec e no fallback do bunx, mais os runners de auto-fetch como pnpm/yarn dlx e deno run npm:, cobrindo resolucao por runner, estado do registry e gates de reporte"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# npx Confusion

> So com autorizacao. Fora do escopo/RoE carregado em ``anubis.guard`` nada
> aqui se aplica. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Quando um package runner pode terminar executando codigo de um pacote diferente do que o
workflow pretendia, ou de um publisher diferente. Em `npx`, `npm exec` e `bunx` o caso
classico e um executavel local que nao existe ser reinterpretado como spec de pacote e
puxado remotamente. Ja os runners de auto-fetch explicito (`pnpm dlx`, `yarn dlx`,
`deno run npm:`) tem semantica propria e sao tratados aqui como um problema vizinho de
identidade de pacote, nao como se herdassem a ordem de fallback do npm - igualar os dois
e o erro mais comum.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Skills que vale carregar junto: `dependency_cve_scanning` para versoes com CVE conhecida,
`infrastructure_lifecycle` para dominios abandonados e recursos de registry,
`agentic_system_security` para a autoridade de um processo MCP/agent, e
`semantic_confusion` para o modelo geral de ordem de lookup.

### A condicao que precisa ser satisfeita

Escolha o ramo conforme o runner - eles nao compartilham o mesmo criterio.

No fallback local-first (`npx`, `npm exec`, `bunx`), todos estes pontos tem de valer ao
mesmo tempo:

1. Um workflow controlado pelo alvo invoca um executavel nu ou um token de pacote
   ambiguo.
2. O pacote pretendido e o nome do executavel dele diferem, ou outra evidencia
   estabelece o publisher/pacote esperado.
3. O executavel nao resolve nos contextos local, workspace, global ou de cache daquele
   runner.
4. O runner entao seleciona uma spec de pacote remota nao pretendida do registry
   configurado.
5. O workflow afetado chega ao executavel desse pacote com autoridade relevante de
   seguranca.

Nos runners de auto-fetch (`pnpm dlx`/`pnx`/`pnpx`, `yarn dlx`, `deno run npm:`) nao
exija nem afirme fallback de binario local ausente - esse mecanismo nem existe ali. O que
importa nesse ramo e a evidencia de que o comando nomeia ou infere um pacote diferente do
pretendido (mismatch de scoped/bin, typo, erro em config gerada, publisher errado) e, em
seguida, a prova do pacote exato buscado, do binario/modulo escolhido, do caminho de
execucao e da autoridade herdada.

Um pacote publico simplesmente nao pertencer ao alvo nao e vulnerabilidade. Terceiro e
normal; o achado e o descompasso entre a proveniencia esperada do executavel e o que o
registry de fato resolve.

### Modelo de resolucao do npm

Anote a versao do npm, porque `npx` usa `npm exec` desde o npm 7 e o resolver muda entre
releases - a mesma invocacao pode resolver diferente so por conta da versao. Modele estas
decisoes, nessa ordem:

```text
bare command
  -> executable in ancestor node_modules/.bin?
  -> executable in global bin?
  -> matching local/global package and usable bin?
  -> matching environment in the npx cache?
  -> treat the command token as a package spec
  -> fetch its manifest from the configured registry
  -> infer one executable from package.json#bin
  -> install into the npx cache and execute
```

Registre tambem:

- diretorio de trabalho e raiz do workspace
- arvore de dependencias local e os links gerados em `node_modules/.bin`
- diretorio global prefix/bin e o cache do npx
- `registry`, regras de registry por scope, configuracao de proxy e autenticacao
- forma do comando, flags, spec/versao do pacote, estado TTY/CI e politica de `yes`
- o resultado da inferencia de executavel quando o pacote expoe zero, um ou varios
  `bin`

Nao funda lookup de nome de pacote e selecao de bin num passo so: o npm pode achar o
manifest e ainda assim falhar porque nao consegue inferir exatamente um executavel. Sao
dois estagios distintos e cada um falha de um jeito.

#### Cada runner tem sua regra

Anote runner e versao exatos e nao reaproveite a ordem local/global/cache do npm para
outra implementacao - cada runner resolve do seu jeito.

| Runner | Comportamento de resolucao a modelar | Binding de pacote / controle de fetch |
|---|---|---|
| `npx` / `npm exec` | Resolucao local/workspace/global/cache seguida de fallback para spec de pacote; a inferencia de executavel depende de `package.json#bin` | `--package <pkg>` amarra o provider; `--no` recusa um prompt de instalacao |
| `bunx` | Checa um pacote instalado localmente, depois pode instalar do npm no cache do Bun | `--package <pkg>` amarra o provider; `--no-install` proibe instalacao |
| `yarn dlx` | Baixa o pacote nomeado no comando para um ambiente temporario por padrao; nao e fallback de bin local | `--package <pkg>` seleciona um pacote provider diferente |
| `pnpm dlx` / `pnx` / `pnpx` | Busca e hotload de um pacote do registry, depois executa o binario default dele; politicas de trust do projeto variam com a versao | `--package=<pkg>` seleciona o provider; prefira dependencias declaradas mais `pnpm exec` quando o fetch remoto nao for pretendido |
| `deno run npm:<pkg>` | Usa spec de pacote npm explicita e cache; um subpath pode selecionar um binario | Fixe o pacote/subpath e modele lock, cache, lifecycle-script e permissoes do Deno |

Tags e ranges mutaveis (`latest`, `next`, `@2`, caret, tilde) sao seletores, nao pins -
resolvem pra coisas diferentes ao longo do tempo. Workflow privilegiado e repetivel pede
versao exata revisada mais enforcement de lockfile/integridade onde o runner suportar.

### Padroes que valem a atencao

**Fallback de executavel nu**

```text
npx internal-tool
npx -y internal-tool
npm exec -- internal-tool
```

O sinal e mais forte em CI, scripts de release, comandos de bootstrap, setup de dev e
config de tool/agent, onde o mesmo comando roda repetidas vezes - repeticao transforma um
fetch acidental em vetor confiavel.

**Pacote scoped versus bin nao scoped** - um pacote scoped pode expor um executavel sem
scope:

```json
{
  "name": "@org/tooling",
  "bin": { "org-tool": "./bin/run.js" }
}
```

Dentro de um workspace bem instalado, `npx org-tool` pode resolver
`node_modules/.bin/org-tool`. Fora dessa arvore, o mesmo comando pode cair no pacote
publico chamado `org-tool`. Trate documentacao, config MCP e scripts de bootstrap como
contextos de execucao distintos, em vez de supor que o resultado local ao repo vale em
todo lugar - e justamente onde o contexto muda que o bug aparece.

**Launchers de agent e MCP** - inspecione `.mcp.json`, config de agent de
editor/desktop, devcontainers e launchers gerados procurando `command: npx` com `-y` e
um nome de pacote ou binario nu. Combine com `agentic_system_security` para saber quais
credenciais, ferramentas, arquivos e acesso de rede esse processo herda - a autoridade do
processo e o que transforma o fetch num problema serio.

### Coletando candidatos

Busque nas superficies executaveis, guardando arquivo, linha, comando e contexto:

```bash
rg -n --no-heading -g '!node_modules' -g '!**/dist/**' \
  -e '\b(npx|npm\s+exec|bunx|pnx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+[^[:space:]]+' \
  -e '\bdeno\s+run\b[^\n]*\bnpm:' \
  -e '"command"\s*:\s*"(npx|bunx|pnx|pnpx|pnpm|yarn|deno)"' \
  -e '"args"\s*:\s*\[[^]]*"(dlx|npm:[^"]+|-y)"' \
  .
```

Varra a arvore inteira de codigo/config, nao uma lista fixa de arquivos: esses comandos
tambem vivem em `scripts/`, hooks husky/lint-staged, tarefas `turbo.json`/`nx.json`,
`.circleci/`, `action.yml` de composite-action, `postCreateCommand` de devcontainer,
`package.json` de workspaces aninhados e config de editor/agent em `.cursor/`,
`.vscode/` e `.mcp.json`. Se a saida gerada for ela mesma distribuida ou executada,
busque dentro do diretorio dela, em vez de excluir todo `dist/` globalmente.

Olhe tambem:

- scripts de pacote e hooks de lifecycle
- mapas `name` e `bin` dos pacotes do workspace
- READMEs e instrucoes de setup geradas
- composite actions e workflows reutilizaveis de CI
- source maps ou metadados de pacote empacotado que revelem comandos internos

Descarte paths, variaveis de shell, flags, built-ins do Node e texto que nao e executado
nem apresentado como comando executavel. Candidato tem de ser algo que de fato roda.

### Estabelecendo a resolucao real

Prefira inspecionar a arvore de dependencias, o lockfile, os pacotes do workspace e os
links `.bin` que ja existem. Nao rode `npm ci` so pra decidir se um comando e local: ele
altera a arvore e pode disparar lifecycle scripts, ou seja, muda exatamente o que voce
esta tentando medir.

Para um ambiente de reproducao versionado, observe o lookup de registry do npm sem deixar
um pacote ausente ser instalado:

```bash
npx --no --loglevel=http <candidate>
```

Leia a saida com cuidado:

- um executavel local pode rodar na hora; `--no` so recusa a instalacao de pacote
  ausente
- uma requisicao HTTP ao registry mostra fallback, nao propriedade nem execucao
  bem-sucedida
- um cancelamento que nomeia o pacote ausente mostra a spec escolhida pelo npm
- cache, instalacoes globais, diretorios pais, workspaces e config de registry podem
  mudar o resultado

Repita a analise em todo contexto que importa: raiz do repo, diretorio de lancamento
documentado, checkout de CI, config de agent gerada e o fluxo de bootstrap-antes-de-
instalar. So troque o contexto do alvo por um diretorio vazio limpo quando a intencao for
entender o mapeamento generico de nomes do npm, nunca para substituir o contexto real.

Nao use `npx --no` como dry-run generico. `bunx --no-install` serve so pra questao de
resolucao local do Bun. `dlx` e `deno run npm:` ja nomeiam um pacote resolvivel
remotamente, entao valide a spec, o registry, o cache/lock, o binario ou subpath e as
permissoes pelo comportamento proprio daquele runner - nao projete o modelo do npm em
cima deles.

### Propriedade e estado do registry

Consulte o registry exato que a config do alvo seleciona e distinga entre:

- pacote pretendido, do publisher esperado
- pacote publico sem relacao, de mesmo nome
- nome nao registrado (`404` de um registry funcional)
- nome privado ou com controle de acesso (`401`/`403`)
- lookup transitorio/rate-limited/bloqueado (`429`, `5xx`, timeout)
- nome placeholder, reservado, disputado ou previamente despublicado

Antes de confiar em qualquer estado, confirme que o caminho de lookup do alvo consegue
diferenciar um pacote existente conhecido de um controle negativo recem-gerado. Resolva o
registry a partir do mesmo diretorio e config do alvo:

```bash
# Public npm example; use a known package from the actual registry when different.
task_registry="$(npm config get registry)"
npm view --registry="$task_registry" lodash name --json
npm view --registry="$task_registry" "$(openssl rand -hex 12)" name --json
```

Rode o par pelo mesmo `.npmrc`, roteamento de scope, autenticacao, proxy e egress do
candidato. `curl` direto ao registry publico e observacao separada, a menos que o runner
do alvo use exatamente essa rota. Um par bem-sucedido prova discriminacao grosseira
positivo/negativo, nao a autenticidade de toda resposta; confira que os documentos
retornados nomeiam o pacote pedido e tem metadados plausiveis.

Se o par falhar ou devolver respostas indistinguiveis, marque o estado do registry no
caminho do alvo como `UNKNOWN`. Uma resposta publica verificada de forma independente
caracteriza o estado publico, mas nao prova o que o runner do alvo resolve. Reconfirme a
ausencia do candidato antes de se apoiar nela - ausencia e um estado perecivel.

Um `404` prova ausencia naquele registry naquele instante, nao que o registro seria
aceito. Similaridade de nome, trademark, reserva, security-hold e unpublish continuam
fatos separados. Dois casos concretos pra checar em vez de inferir:

- Um placeholder de seguranca do proprio registry pode ocupar o nome mesmo com unica
  versao `0.0.1-security`. Nao identifique pela versao: inspecione packument,
  description, dist-tags, maintainers de topo e de versao, e o publisher da versao como
  `_npmUser`.
- O npm recusa nome novo nao scoped que colide com um existente apos remover `.`, `-` e
  `_`. Normalize candidato e nomes existentes: consultar so a forma sem pontuacao do
  candidato pega `some-tool` versus `sometool`, mas perde a direcao inversa quando o
  pacote existente tem pontuacao. Isso e evidencia de elegibilidade pela politica do
  registry, nao garantia de que o registro passaria.

Quando o candidato ja esta registrado, separe a organizacao do alvo de um terceiro sem
relacao antes de chamar de conflito. Correlacione `npm owner ls <name>`, metadados de
publisher por versao, organizacoes npm sabidamente do alvo e proveniencia de repositorio
verificada de forma independente. Campos repository/homepage sao autoafirmados e nao
decidem propriedade sozinhos. Se a identidade ficar ambigua, marque `UNKNOWN` em vez de
forcar uma conclusao.

### Validacao e impacto

Demonstre a declaracao completa do resolver:

```text
target-controlled invocation and context
  -> intended executable absent
  -> exact public package spec selected
  -> package ownership/availability state
  -> execution trigger and inherited authority
```

Nao reporte nome nao registrado sem caminho de execucao, nem caminho de execucao cujo
comando e satisfeito localmente em todo contexto relevante. Derive o impacto do ambiente
que roda o pacote: workstation de dev, job de CI, pipeline de release, runtime de agent,
build de container ou workflow so de documentacao. O ambiente define o estrago, nao o
rotulo.

### Como reportar

Aqui nao ha CVE nem versao instalada vulneravel, entao isso nao passa por
`create_dependency_report` (essa ferramenta exige CVE casado com advisory). Use
`create_vulnerability_report` so depois que a condicao central aplicavel estiver
totalmente verificada.

Lookup de registry ou `404` isolado e evidencia de candidato, nao PoC. O relatorio tem de
preservar a invocacao do alvo e o contexto de execucao, mostrar o pacote e o
binario/modulo exatos selecionados, demonstrar a transicao de execucao do runner num
setup controlado representativo sem publicar o nome contestado, e estabelecer a autoridade
herdada por aquele processo. Havendo codigo, inclua a invocacao/config responsavel e a
correcao concreta em `code_locations`.

Nao abra achado para referencia so de documentacao/comentario, comando satisfeito
localmente, nome nao registravel, propriedade ambigua ou cadeia que para antes da execucao
do pacote. Guarde-os como nota de investigacao so quando util.

Derive o CVSS do caminho demonstrado, nao de um rotulo fixo. Pese a acao necessaria de
dev/usuario, pre-requisitos de registry e config, permissoes do runner, disponibilidade de
credencial e a confidencialidade/integridade/disponibilidade de fato expostas. CI, release,
build de container ou agent podem ser severos, mas o nome do contexto sozinho nao
estabelece High ou Critical - e preciso o caminho inteiro.

Deduplique por causa-raiz, ativo/workflow afetado e remediacao. Junte call sites quando o
mesmo erro de config e a mesma correcao se aplicam; mantenha separados quando o mesmo
candidato afeta produtos, tenants, semantica de runner, autoridade ou correcoes
diferentes.

### Falsos positivos

- O executavel vem de uma dependencia declarada em todo contexto real de execucao.
- `npx --package @scope/pkg <bin>` amarra o executavel ao pacote pretendido.
- Uma spec versionada ou registry por scope aponta para o publisher pretendido.
- O pacote publico e a ferramenta de terceiro escolhida de proposito.
- O npm busca o manifest mas nao consegue inferir nem executar um bin.
- A referencia so aparece em texto gerado/minificado, sem call site executavel.
- Um erro de registry/proxy foi lido como nome nao registrado, ou o par de controle no
  caminho do alvo ficou inconclusivo.
- O pacote esta ausente mas a politica do registry impede o registro contestado.
- O comando resolve para a ferramenta de ecossistema escolhida de proposito e o
  publisher esperado.
- O nome ja registrado pertence a propria organizacao do alvo.
- Uma spec explicita de `dlx` ou `npm:` foi tratada como fallback local ausente sem
  evidencia de mismatch de pacote/publisher.

### Remediacao

- Instale o pacote pretendido e invoque o executavel local dele por um script npm.
- No npm, amarre e fixe o provider: `npx --package @org/tool@<version> org-tool`; use
  `--no` quando a dependencia ausente tiver de falhar.
- No Bun, use `bunx --package @org/tool@<version> org-tool` e `--no-install` quando a
  instalacao remota nao for pretendida.
- Troque `yarn dlx`/`pnpm dlx` em workflow repetivel ou privilegiado por dependencia
  declarada e travada mais o `exec` local do runner. Se execucao efemera for mesmo
  necessaria, amarre e fixe o pacote provider explicitamente.
- No Deno, fixe o pacote `npm:` e o subpath do binario, mantenha lockfile revisado, use
  operacao cache-only quando couber e conceda so as permissoes exigidas.
- Roteie scopes privados para o registry pretendido e bloqueie o fallback publico.
- Fixe versoes e lockfiles em workflow privilegiado.
- Troque launcher de agent `npx -y <name>` por spec revisada, qualificada por publisher
  e com versao fixada.

### Em resumo

Confusao de package runner e bug de identidade e de contexto de execucao. Prove a
transicao especifica do runner, separe nome de binario de nome de pacote, verifique estado
de registry e publisher sem igualar ausencia a elegibilidade, e reporte so quando houver
um caminho de execucao completo sob a autoridade real do workflow afetado.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
