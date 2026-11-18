---
name: npx-confusion
description: Teste de confusão de identidade de pacote e de executável em npx, npm exec e no fallback do bunx, mais runners de auto-fetch explícito como pnpm/yarn dlx e deno run npm:, com análise de resolução específica por runner, controles de estado do registry, gates de reporte e eliminação de falso-positivo
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/custom/npx_confusion.md
---

# npx Confusion

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de confusão de identidade de pacote e de executável em npx, npm exec e no fallback do bunx, mais runners de auto-fetch explícito como pnpm/yarn dlx e deno run npm:, com análise de resolução específica por runner, controles de estado do registry, gates de reporte e eliminação de falso-positivo

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill quando um package runner puder executar código de um pacote diferente
do publisher ou do pacote que o workflow pretendia. Para `npx`, `npm exec` e `bunx`,
o caso recorrente é um executável local ausente sendo reinterpretado como spec de
pacote buscada remotamente. Runners de auto-fetch explícito como `pnpm dlx`,
`yarn dlx` e `deno run npm:` têm semântica diferente; analise-os como problema
adjacente de identidade de pacote, em vez de fingir que compartilham a ordem de
fallback do npm.

Carregue `dependency_cve_scanning` para versões vulneráveis conhecidas,
`infrastructure_lifecycle` para domínios abandonados ou recursos de registry,
`agentic_system_security` para a autoridade de um processo MCP/agent, e
`semantic_confusion` para o modelo geral de ordem de lookup.

### Condição central

Escolha o ramo que corresponde ao runner.

Para fallback local-first (`npx`, `npm exec` ou `bunx`), exija tudo o seguinte:

1. Um workflow controlado pelo alvo invoca um executável nu ou um token de pacote
   ambíguo.
2. O pacote pretendido e o nome do executável dele diferem, ou outra evidência
   estabelece o publisher/pacote esperado.
3. O executável não resolve no contexto local, workspace, global ou de cache real do
   workflow, conforme aplicável àquele runner.
4. O runner então seleciona uma spec de pacote remota não pretendida a partir do
   registry configurado.
5. O workflow afetado chega ao executável daquele pacote com autoridade relevante de
   segurança.

Para runners de auto-fetch explícito (`pnpm dlx`/`pnx`/`pnpx`, `yarn dlx` ou
`deno run npm:`), não exija nem afirme fallback de binário local ausente. Exija
evidência de que o comando nomeia ou infere um pacote diferente do pretendido pelo
workflow, como mismatch de pacote scoped/bin, typo, erro em configuração gerada ou
publisher errado. Depois prove o pacote exato buscado, o binário/módulo escolhido, o
caminho de execução e a autoridade herdada.

Um pacote público estar apenas fora da propriedade do alvo não é vulnerabilidade.
Pacotes de terceiros são normais; o mismatch entre a proveniência do executável
pretendido e a resolução real no registry é o achado.

### Modelo de resolução

Registre a versão do npm, porque `npx` usa `npm exec` desde o npm 7 e o comportamento
do resolver muda entre releases. Para npm, modele estas decisões:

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

Registre também:

- diretório de trabalho e raiz do workspace
- árvore de dependências local e links gerados em `node_modules/.bin`
- diretório global prefix/bin e cache do npx
- `registry`, regras de registry por scope, configuração de proxy e autenticação
- forma do comando, flags, spec/versão do pacote, estado TTY/CI e política de `yes`
- o resultado da inferência de executável do npm quando o pacote expõe zero, um ou
  vários `bin`

Não colapse lookup de nome de pacote e seleção de bin num passo só. O npm pode buscar
um manifest e ainda falhar porque não consegue inferir exatamente um executável.

#### Distinções entre runners

Registre o runner e a versão exatos. Não reutilize a ordenação local/global/cache do
npm para outra implementação.

| Runner | Comportamento de resolução a modelar | Binding de pacote / controle de fetch |
|---|---|---|
| `npx` / `npm exec` | Resolução local/workspace/global/cache seguida de fallback para spec de pacote; a inferência de executável depende de `package.json#bin` | `--package <pkg>` amarra o provider; `--no` recusa um prompt de instalação |
| `bunx` | Checa um pacote instalado localmente, depois pode instalar do npm no cache do Bun | `--package <pkg>` amarra o provider; `--no-install` proíbe instalação |
| `yarn dlx` | Baixa o pacote nomeado no comando para um ambiente temporário por padrão; não é fallback de bin local | `--package <pkg>` seleciona um pacote provider diferente |
| `pnpm dlx` / `pnx` / `pnpx` | Busca e hotload de um pacote do registry, depois executa o binário default dele; políticas de trust do projeto variam com a versão | `--package=<pkg>` seleciona o provider; prefira dependências declaradas mais `pnpm exec` quando o fetch remoto não for pretendido |
| `deno run npm:<pkg>` | Usa spec de pacote npm explícita e cache; um subpath pode selecionar um binário | Fixe o pacote/subpath e modele lock, cache, lifecycle-script e permissões do Deno |

Trate tags e ranges mutáveis como `latest`, `next`, `@2`, caret e tilde como
seletores, não pins. Um workflow privilegiado e repetível precisa de versão exata
revisada mais enforcement de lockfile/integridade onde o runner suportar.

### Padrões de alto sinal

#### Fallback de executável nu

```text
npx internal-tool
npx -y internal-tool
npm exec -- internal-tool
```

O sinal é mais forte em CI, scripts de release, comandos de bootstrap, setup de dev e
configuração de tool/agent onde o mesmo comando roda repetidamente.

#### Pacote scoped versus bin não scoped

Um pacote scoped pode expor um executável não scoped:

```json
{
  "name": "@org/tooling",
  "bin": { "org-tool": "./bin/run.js" }
}
```

Dentro de um workspace instalado corretamente, `npx org-tool` pode resolver
`node_modules/.bin/org-tool`. Fora dessa árvore, o mesmo comando pode cair no pacote
público chamado `org-tool`. Trate documentação, configuração MCP e scripts de
bootstrap como contextos de execução separados, em vez de assumir que o resultado
local ao repo vale em todo lugar.

#### Launchers de agent e MCP

Inspecione `.mcp.json`, configuração de agent de editor/desktop, devcontainers e
launchers de ferramenta gerados em busca de `command: npx` com `-y` e um nome de
pacote ou binário nu. Combine esta análise de resolver com `agentic_system_security`
para determinar as credenciais, ferramentas, arquivos e acesso de rede herdados por
esse processo.

### Coleta de candidatos

Busque nas superfícies executáveis e retenha arquivo, linha, comando e contexto de
execução:

```bash
rg -n --no-heading -g '!node_modules' -g '!**/dist/**' \
  -e '\b(npx|npm\s+exec|bunx|pnx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+[^[:space:]]+' \
  -e '\bdeno\s+run\b[^\n]*\bnpm:' \
  -e '"command"\s*:\s*"(npx|bunx|pnx|pnpx|pnpm|yarn|deno)"' \
  -e '"args"\s*:\s*\[[^]]*"(dlx|npm:[^"]+|-y)"' \
  .
```

Busque na árvore de código/configuração, não numa lista fixa de arquivos: esses
comandos também vivem em `scripts/`, hooks husky/lint-staged, definições de tarefa
`turbo.json`/`nx.json`, `.circleci/`, `action.yml` de composite-action,
`postCreateCommand` de devcontainer, arquivos `package.json` de workspaces aninhados
e config de editor/agent em `.cursor/`, `.vscode/` e `.mcp.json`. Se a saída gerada
for ela própria distribuída ou executada, busque no diretório específico dela
separadamente, em vez de incluir globalmente todo artefato `dist/`.

Inspecione também:

- scripts de pacote e hooks de lifecycle
- mapas `name` e `bin` dos pacotes do workspace
- READMEs e instruções de setup geradas
- composite actions de CI e workflows reutilizáveis
- source maps ou metadados de pacote empacotado que revelem comandos internos

Descarte paths, variáveis de shell, flags, built-ins do Node e texto que não é
executado nem apresentado como comando executável.

### Estabeleça a resolução real

Prefira inspecionar a árvore de dependências existente, o lockfile, os pacotes do
workspace e os links `.bin`. Não rode `npm ci` só para decidir se um comando é local:
ele altera a árvore e pode executar lifecycle scripts.

Para um ambiente de reprodução versionado, registre o lookup de registry do npm sem
permitir que um pacote ausente seja instalado:

```bash
npx --no --loglevel=http <candidate>
```

Interprete com cuidado:

- um executável local pode rodar imediatamente; `--no` só recusa a instalação de
  pacote ausente
- uma requisição HTTP ao registry mostra fallback, não propriedade nem execução
  bem-sucedida
- um cancelamento nomeando o pacote ausente mostra a spec de pacote escolhida pelo
  npm
- cache, instalações globais, diretórios pais, workspaces e configuração de registry
  podem mudar o resultado

Repita a análise de resolução em todo contexto que importa: raiz do repositório,
diretório de lançamento documentado, checkout de CI, configuração de agent gerada e
fluxo de bootstrap-antes-de-instalar. Não substitua um diretório vazio limpo pelo
contexto do alvo, exceto para entender o mapeamento genérico de nomes do npm.

Não aplique `npx --no` como flag genérica de dry-run. Use `bunx --no-install` só para
a questão de resolução local do Bun. `dlx` e `deno run npm:` já nomeiam um pacote
resolvível remotamente, então valide a spec de pacote, o registry, o cache/lock, o
binário ou subpath selecionado e as permissões usando o comportamento próprio daquele
runner.

### Propriedade e estado do registry

Consulte o registry exato selecionado pela configuração do alvo, depois distinga:

- pacote pretendido, de propriedade do publisher esperado
- pacote público não relacionado com o mesmo nome
- nome não registrado (`404` de um registry funcional)
- nome privado ou com controle de acesso (`401`/`403`)
- lookup transitório/rate-limited/bloqueado (`429`, `5xx`, timeout)
- nome placeholder, reservado, disputado ou previamente despublicado

Antes de confiar em qualquer um desses estados, verifique se o caminho de lookup do
alvo consegue distinguir um pacote existente conhecido de um controle negativo
recém-gerado. Resolva o registry a partir do mesmo diretório de trabalho e
configuração usados pelo alvo:

```bash
# Public npm example; use a known package from the actual registry when different.
task_registry="$(npm config get registry)"
npm view --registry="$task_registry" lodash name --json
npm view --registry="$task_registry" "$(openssl rand -hex 12)" name --json
```

Rode o par pelo mesmo `.npmrc`, roteamento de scope, autenticação, proxy e caminho de
egress do candidato. Requisições `curl` diretas ao registry público são observação
separada, a menos que o runner do alvo use exatamente essa rota. Um par bem-sucedido
estabelece discriminação grosseira positivo/negativo, não autenticidade de toda
resposta de candidato; verifique que os documentos retornados nomeiam o pacote pedido
e contêm metadados plausíveis de registry.

Se o par falhar ou retornar respostas indistinguíveis, marque o estado do registry no
caminho do alvo como `UNKNOWN`. Uma resposta de registry público verificada de forma
independente pode caracterizar o estado público, mas não prova o que o runner do alvo
resolve. Reconforme a ausência do candidato antes de se apoiar nela.

Um `404` prova ausência naquele registry naquele momento; não prova por si só que o
registro seria aceito. Regras de similaridade de registry, trademark, reserva,
security-hold e unpublish continuam fatos separados. Dois casos concretos para
checar em vez de inferir:

- Um placeholder de segurança pertencente ao registry ocupa o nome mesmo quando a
  única versão é `0.0.1-security`. Não identifique um pela versão sozinha: inspecione
  o packument, description, dist-tags, maintainers de nível superior e de versão, e o
  publisher da versão, como `_npmUser`.
- O npm rejeita nomes novos não scoped que colidem com um pacote existente após
  remover `.`, `-` e `_`. Normalize o candidato e os nomes existentes: consultar só a
  forma sem pontuação do candidato pega `some-tool` versus `sometool`, mas perde a
  direção inversa quando o pacote existente contém pontuação. Trate isso como
  evidência de elegibilidade pela política do registry, não como garantia de que o
  registro passaria de todo modo.

Quando um nome candidato já está registrado, distinga a organização do próprio alvo
de um terceiro não relacionado antes de chamar de conflito. Correlacione
`npm owner ls <name>`, metadados de publisher em nível de versão, organizações npm
conhecidas como controladas pelo alvo e proveniência de repositório verificada
independentemente. Campos repository/homepage são evidência de apoio autoafirmada e
não decidem propriedade sozinhos. Se a identidade do publisher continuar ambígua,
marque `UNKNOWN`.

### Validação e impacto

Demonstre a declaração completa do resolver:

```text
target-controlled invocation and context
  -> intended executable absent
  -> exact public package spec selected
  -> package ownership/availability state
  -> execution trigger and inherited authority
```

Não reporte um nome não registrado sem caminho de execução, nem um caminho de
execução cujo comando é satisfeito localmente em todo contexto relevante. Derive o
impacto do ambiente que executa o pacote: workstation de dev, job de CI, pipeline de
release, runtime de agent, build de container ou workflow só de documentação.

### Reporte

Aqui não há CVE nem versão instalada vulnerável, então isso não passa por
`create_dependency_report`; aquela ferramenta exige CVE casada com advisory. Use
`create_vulnerability_report` só depois que a condição central aplicável estiver
totalmente verificada.

Um lookup de registry ou `404` sozinho é evidência de candidato, não PoC funcional. O
relatório precisa preservar a invocação do alvo e o contexto de execução, mostrar o
pacote e o binário/módulo exatos selecionados, demonstrar a transição de execução do
runner num setup controlado representativo sem publicar o nome contestado, e
estabelecer a autoridade herdada por aquele processo. Quando houver código
disponível, inclua a invocação/configuração responsável e a correção concreta em
`code_locations`.

Não abra achado para referências só de documentação/comentário, comandos satisfeitos
localmente, nomes não registráveis, propriedade ambígua ou cadeias que param antes da
execução do pacote. Retenha-os como nota de investigação só quando útil.

Derive o CVSS do caminho demonstrado, não de um rótulo fixo de severidade. Considere
ação necessária de dev/usuário, pré-requisitos de registry e configuração, permissões
do runner, disponibilidade de credencial e a confidencialidade, integridade e
disponibilidade realmente expostas. Um contexto de CI, release, build de container ou
agent pode ser severo, mas o nome do contexto sozinho não estabelece impacto High ou
Critical.

Deduplique por causa raiz, ativo/workflow afetado e remediação. Combine call sites
quando o mesmo erro de configuração e a mesma correção se aplicam; mantenha achados
separados quando o mesmo nome candidato afeta produtos, tenants, semântica de runner,
autoridade ou correções diferentes.

### Falsos positivos

- O executável é fornecido por uma dependência declarada em todo contexto real de
  execução.
- `npx --package @scope/pkg <bin>` amarra explicitamente o executável ao pacote
  pretendido.
- Uma spec de pacote versionada ou registry por scope aponta para o publisher
  pretendido.
- O pacote público é a ferramenta de terceiro escolhida de propósito.
- O npm busca o manifest mas não consegue inferir nem executar um bin.
- A referência aparece só em texto gerado/minificado sem call site executável.
- Um erro de registry/proxy é lido como nome não registrado, ou o par de controle no
  caminho do alvo é inconclusivo.
- Um pacote está ausente mas a política do registry impede o registro contestado.
- O comando resolve para a ferramenta de ecossistema escolhida de propósito e o
  publisher esperado.
- O nome já registrado pertence à própria organização do alvo.
- Uma spec explícita de `dlx` ou `npm:` é tratada como fallback local ausente sem
  evidência de mismatch de pacote/publisher.

### Remediação

- Instale o pacote pretendido e invoque o executável local dele por um script npm.
- Para npm, amarre e fixe o provider: `npx --package @org/tool@<version> org-tool`;
  use `--no` quando uma dependência ausente tiver que falhar.
- Para Bun, use `bunx --package @org/tool@<version> org-tool` e `--no-install` quando
  a instalação remota não for pretendida.
- Substitua `yarn dlx`/`pnpm dlx` em workflows repetíveis ou privilegiados por uma
  dependência declarada e travada mais o comando `exec` local do runner. Quando
  execução efêmera for necessária, amarre e fixe o pacote provider explicitamente.
- Para Deno, fixe o pacote `npm:` e o subpath do binário, mantenha um lockfile
  revisado, use operação cache-only quando apropriado e conceda só as permissões que
  o comando exige.
- Roteie scopes privados para o registry pretendido e impeça o fallback público.
- Fixe versões de pacote e lockfiles em workflows privilegiados.
- Substitua launchers de agent do tipo `npx -y <name>` por specs de pacote
  revisadas, qualificadas por publisher e com versão fixada.

### Resumo

Trate confusão de package runner como bug de identidade e contexto de execução. Prove
a transição específica do runner, distinga nomes de binário de nomes de pacote,
verifique estado de registry e publisher sem igualar ausência a elegibilidade, e
reporte só um caminho de execução completo sob a autoridade real do workflow afetado.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
