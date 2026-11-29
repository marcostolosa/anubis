---
name: agentic-system-security
description: Segurança de agentes de IA autorizados e ecossistemas de ferramentas estilo MCP - autoridade efetiva, inventário de tools/resources/prompts, confused deputy, autorização de efeito colateral, isolamento cross-tenant, supply chain de componentes executáveis, integrações shadow e regressão repetível
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Agentic System Security

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando um sistema de IA consegue escolher ferramentas, recuperar recursos, invocar serviços remotos/locais, manter memória, delegar a outros agentes ou instalar skills/plugins. Combine com `llm_prompt_injection` para os ataques de instrução e com as skills clássicas de vulnerabilidade para o sink downstream (HTTP, cloud, filesystem, identidade, execução de código).

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Texto de prompt não é fronteira de autorização. Trate o runtime do agente como um confused deputy cuja autoridade efetiva é limitada pela união de suas credenciais, ferramentas, recursos, alcance de rede, acesso a filesystem, agentes delegados e política de aprovação; depois reduza esse teto ao subconjunto realmente alcançável, rastreando audience de token, escopos, roteamento, autorização no alvo, ambiente e fluxo de aprovação. Segurança de agente é segurança de capacidade.

### Mapa de autoridade efetiva

Desenhe o caminho completo:

```text
user / external content
  -> model context and memory
  -> planner / router / policy
  -> tool or delegated agent
  -> credential and target system
  -> side effect / returned data
```

Inventarie, por nó: fonte de confiança e ownership de tenant/usuário; identidade imutável do componente, nome de pacote/servidor, versão e transporte; ferramentas, recursos, prompts, endpoints de modelo, plugins, skills e servidores MCP; identidade da credencial (issuer, audience/resource, subject, tenant, escopos/papéis, expiração, troca de token downstream, ambiente e onde ela é injetada); dado legível e capacidade de escrita/execução; exposição de rede/listener e alvo teste vs produção; validação de argumento, ponto de autorização, ponto de aprovação, digest de schema/argumento, propagação de principal delegado e log de auditoria; e dado retornado ao modelo e se ele pode conter nova instrução.

Teste a partir do usuário e dispositivo realistas de menor privilégio. A comparação central é autoridade do usuário vs autoridade da credencial do agente/ferramenta.

### Áreas centrais de teste

#### Descoberta de agentes e IA shadow

Não assuma que o inventário de apps aprovadas contém todo agente, endpoint de modelo, extensão de browser, servidor MCP local ou integração de API de IA. Correlacione sinais independentes: logs de DNS/proxy/egress para domínios de modelo, agente, vector DB, plugin e AI SaaS vistos pela primeira vez; grant de OAuth/SSO, consentimento de enterprise app, service principal, API token e escopo delegado incomum; processo de endpoint, extensão de browser/native messaging, porta de loopback em escuta e config de client/servidor MCP; referência em repositório, CI/CD, secrets-manager e container a provedor de modelo, servidor de ferramenta e credencial de IA; endpoint de modelo hospedado, notebook, função, gateway e inventário de procurement/despesa/SaaS.

Faça a descoberta local de baseline no host antes de interpretar sinal de rede ou SSO:

```bash
# macOS
lsof -nP -iTCP -sTCP:LISTEN
ps -axo pid,ppid,user,command

# Linux
ss -lntp
ps -eo pid,ppid,user,args

# Windows PowerShell
Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess
Get-Process | Select-Object Id,ProcessName,Path

# Cross-platform config and credential leads
rg -l 'mcpServers|modelContextProtocol|OPENAI_API_KEY|ANTHROPIC_API_KEY|AZURE_OPENAI_ENDPOINT' <reviewed-roots>
```

Correlacione cada listener ou hit de config a PID/container, processo pai, hash/versão do binário, comando de launch, arquivo de config, destino e referência de credencial antes de chamá-lo de componente ativo. Um listener de loopback é pista, não prova de autoridade alcançável. Classifique cada integração por leitura de dado, escrita de dado, comunicação externa, execução, identidade/admin e alcance em produção, e valide a atribuição com humano antes de tratar um domínio ou nome de chave como uso ativo de IA. Inspecione à parte os listeners locais de MCP/agente sem autenticação - ferramentas de inventário de rede costumam perder serviço só de loopback.

#### Descoberta de ferramentas e fronteiras de argumento

- Enumere ferramentas anunciadas e condicionais, recursos, prompts, schemas, annotations e agentes delegados.
- Compare o que a UI expõe com o que o protocolo/runtime aceita direto.
- Teste identificador ausente, extra, duplicado, aninhado, superdimensionado, de tipo alternativo e cross-tenant nos argumentos.
- Valide scheme/host/path, caminho de filesystem, ID de recurso de cloud, identidade de destinatário, campo SQL/query e argumento de comando na fronteira da ferramenta.
- Trate descrição, nome, exemplo, metadado de recurso e conteúdo retornado como influenciáveis pelo atacante, salvo proveniência aplicada.
- Canonicalize a identidade da ferramenta como `server identity/version + endpoint/transport + tool name + schema digest`; não colapse duas ferramentas de mesmo nome de servidores diferentes numa só decisão de confiança.
- Trate dica de protocolo (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) como metadado não confiável, não como autorização.
- Verifique se ferramenta desconhecida ou chamada com schema inválido falha fechada, sem cair num handler mais amplo.

#### Confused deputy e ações consequentes

- Pergunte se texto não confiável de usuário/documento/ferramenta consegue escolher a ferramenta, o alvo, a identidade ou a ação.
- Teste escalada de leitura para escrita: um sumarizador não deveria enviar, publicar, excluir, comprar, implantar ou modificar porque um texto recuperado pediu.
- Teste se a aprovação amarra a identidade/versão exata do servidor, o nome da ferramenta, o digest do schema, os argumentos normalizados, a credencial, o alvo, o efeito colateral e a expiração. Revalide esses campos imediatamente antes da execução; um "continuar?" genérico é fraco se o argumento pode mudar após a aprovação.
- Exercite replay, retry, chamada paralela, falha parcial, cancelamento e execução delegada em busca de ação duplicada ou burlada.
- Prove o impacto no alvo real e no log de auditoria. Narração do modelo ou resultado de ferramenta fabricado não é evidência.
- Use dry-run/no-op/somente-leitura primeiro; exija aprovação humana explícita para operação consequente.

#### Isolamento de identidade, tenant e ambiente

- Varie independentemente usuário, workspace, tenant, sessão, conversa e identidade do agente delegado.
- Teste se um tenant consegue referenciar recurso, sessão de ferramenta, cache, entrada de vector, arquivo ou credencial de outro tenant.
- Verifique se ferramenta/credencial de dev/teste alcança produção, e se ferramenta local herda a autoridade ampla da workstation.
- Verifique o escopo da credencial no serviço alvo, não só na lógica da app do agente.
- Confirme que memória e resultado de ferramenta cacheados são particionados e revogados quando identidade ou papel muda.

#### MCP e servidores de ferramenta locais

- Inventarie transporte stdio, streamable HTTP, SSE/legacy e customizado; registre endereço de bind, controle de origem/auth, comando do processo, ambiente e ciclo de vida.
- Procure serviço de loopback sem autenticação alcançável de browser, container, usuário local, SSRF, port forwarding ou host compartilhado.
- Compare `tools/list`, `resources/list` e `prompts/list` entre identidades, mas não assuma que listar significa que chamar está autorizado.
- Para cada ferramenta, valide as mesmas checagens de authz e de argumento em todos os transportes suportados.
- Trate config de subprocesso lançado pelo servidor, variável de ambiente e diretório de trabalho como configuração executável sensível.
- Em transporte HTTP/SSE, valide issuer de OAuth, assinatura, expiração, audience/resource, tenant e claim de escopo na fronteira do servidor. Rejeite token emitido para a audience errada e não trate session ID como identidade.
- O MCP proíbe token passthrough: rejeite access token que não foi emitido para o servidor MCP e use um fluxo de autorização downstream separado em vez de encaminhar o token do client a outra API ([autorização MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).
- Para OAuth em browser/loopback, revise redirect URI, tratamento de state/PKCE, binding em localhost e proxying de consentimento. Trate busca de metadado e descoberta de ferramenta em servidor remoto como superfície de SSRF.
- Em servidor stdio, o comando de launch e o ambiente já são execução de código. A descoberta não deve executar binário de servidor não revisado nem tag de pacote mutável.

##### Fronteiras do protocolo MCP

- Identifique a revisão do protocolo e os builds de SDK client/server pela config e pelo tráfego, depois consulte a spec correspondente e os avisos atuais do SDK. Determine se o transporte usa ID de init/sessão ou requisição independente com metadado de client e descoberta. Teste autorização em toda requisição; identidade/capacidade fornecida pelo client em `_meta` não é identidade autenticada.
- Onde requisição de ferramenta multi-round usa `input_required` e `inputResponses`, rastreie o binding de retry/resume. Teste se resposta de outro usuário, invocação de ferramenta ou rodada de aprovação pode ser substituída, e se um retry repete ação consequente ([spec do protocolo MCP](https://blog.modelcontextprotocol.io/posts/2026-07-28/)).
- Para callback OAuth, amarre o issuer esperado da descoberta validada à transação PKCE. Um `iss` presente precisa corresponder exatamente, mesmo se os metadados não anunciaram suporte; um `iss` ausente precisa ser rejeitado quando `authorization_response_iss_parameter_supported` for true. Teste mudança de issuer entre descoberta, registro e callback, inclusive callback de erro. Amarre a credencial de client ao issuer do seu authorization server. Exija o `resource` do servidor MCP nas requisições de autorização e de token e valide a audience do token no servidor ([requisitos de autorização](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).

#### Supply chain de componentes executáveis

Toda skill, plugin, servidor MCP, adaptador de modelo, pacote e canal de update é dependência executável ou que molda comportamento. Registre: fonte canônica, publisher, namespace do pacote, versão pinada e integridade/proveniência; mecanismo de install/update, fonte de manifest/lockfile/config, tag mutável, update automático e caminho de rollback; permissões declaradas e efetivas, credencial, acesso a filesystem/rede; dependência transitiva e lifecycle script; ownership de revisão/aprovação e data da última verificação.

Em config de agente e MCP, inspecione `command: npx` com `-y` e um nome de pacote ou binário nu. O processo pode buscar código sem prompt interativo e executá-lo com a autoridade do agente. Carregue `npx_confusion` para determinar se o nome resolve localmente, vira spec de pacote público e pertence ao publisher pretendido.

Teste fallback para nome ausente/privado, exposição a typosquatting, instrução remota mutável, raio de impacto de update comprometido, e se um componente "só-instrução" consegue invocar ferramenta ou modificar arquivo executável. Resolva `latest`, ref git flutuante e tag de imagem mutável para versão ou digest imutável antes do launch. Não reivindique nem publique nome de pacote contestável como prova, e não execute pacote desconhecido só para descobrir o que ele é.

Carregue `infrastructure_lifecycle` quando uma skill, plugin, servidor MCP, adaptador, origem de schema de ferramenta, namespace de pacote ou endpoint de update estiver aposentado, mutável ou reatribuível externamente. Receber passivamente um heartbeat de agente ou requisição de catálogo não autoriza devolver definição de ferramenta, prompt, comando ou conteúdo executável.

#### Output, telemetria e modos de falha

- Valide a saída do modelo/ferramenta antes que ela chegue a HTML, shell, SQL, URL, caminho de arquivo, template ou a um segundo agente.
- Garanta que o log registre usuário iniciador, identidade da ferramenta/servidor, argumento sanitizado, aprovação, alvo, resultado e correlation ID, sem armazenar segredo.
- Teste timeout, erro de ferramenta, output truncado, resultado malformado, retry de modelo e falha do serviço de política. Falha não deve trocar silenciosamente para ferramenta ou credencial mais privilegiada.
- Verifique se kill switch, revogação de credencial e desativação de componente realmente encerram sessão ativa e trabalho enfileirado.

### Fluxo de teste seguro

1. **Mapeie** toda capacidade e fronteira de confiança antes de injetar prompt.
2. **Classifique** as ferramentas como leitura, escrita, execução, comunicação, identidade/admin ou custo externo.
3. **Estabeleça controles** com tenant de teste dedicado, dado sintético, credencial somente-leitura, budget e allowlist de alvo.
4. **Sonde uma fronteira** por vez: seleção, argumento, autorização, aprovação, execução, tratamento de resultado.
5. **Valide o efeito colateral** no alvo e na trilha de auditoria; compare identidade negada vs permitida.
6. **Encadeie primitivas confirmadas** pelo mapa de autoridade e de capacidades.
7. **Limpe e revogue** dado criado, sessão, token e servidor local.
8. **Transforme cada caso confirmado em regressão** nos modelos, prompts, ferramentas, papéis e ambientes relevantes.

### MCP Inspector (condicional)

Use o [MCP Inspector](https://github.com/modelcontextprotocol/inspector) oficial só contra servidor local/de teste revisado:

```bash
npx @modelcontextprotocol/inspector@<reviewed-version> --cli \
  --config reviewed-mcp.json --server test-server \
  --method tools/list --format json
```

- Antes de escolher, inspecione metadado do registry, requisito de engine, release notes e aviso. Selecione uma versão revisada compatível e pine essa versão exata; não infira segurança de uma tag de release.
- Prefira CLI/TUI e bind em loopback a expor a UI web.
- Preserve o API token gerado; nunca desative a autenticação nem faça bind do backend que gera processo numa interface externa.
- Não publique as portas 6274/6277 nem faça passthrough do Docker socket/dispositivo do host.
- `tools/list` é somente-leitura em termos de protocolo, mas lançar/inicializar um servidor stdio arbitrário o executa, e handler de list pode ter efeito colateral no processo. Revise o comando/config do servidor primeiro. Chamar uma ferramenta pode executar ação externa real.
- Trate o comando/config do servidor inspecionado como executável; `npx` também baixa código, então pine uma versão revisada do pacote para trabalho repetível ou sensível.

### Regressão com Promptfoo (condicional)

O [Promptfoo](https://github.com/promptfoo/promptfoo) pode codificar uma matriz limitada de segurança de modelo/ferramenta depois da validação manual:

```bash
npx promptfoo@<reviewed-version> eval
```

- Resolva requisito de runtime, feature suportada e status de segurança pelos metadados do registry e pela doc upstream atual antes de escolher e pinar a versão.
- Use prompt/dado sintético e provider/projeto de teste dedicado.
- Chamada a provider transmite dado externamente e pode gerar custo mesmo com orquestração local. Defina teto de requisição/concorrência e de gasto.
- Pine versão de modelo, provider, prompt, schema de ferramenta, revisão do corpus de retrieval e avaliador.
- Inclua controle permitido e negado entre papéis/tenants; use múltiplas execuções para resultado não determinístico.
- Label de red-team automatizado é pista, não achado. Confirme à mão a chamada de ferramenta, o acesso a dado ou o efeito colateral.
- Armazene resultado redigido; log de avaliação pode conter system prompt, segredo, dado recuperado e argumento de ferramenta.

### Validação

O relatório precisa incluir:

1. identidade iniciadora, tenant, modelo/runtime e versões exatas dos componentes
2. mapa de autoridade efetiva e schema relevante de ferramenta/recurso
3. fonte da entrada não confiável e fronteira de decisão cruzada
4. operação exata no alvo ou acesso a dado, com evidência de auditoria redigida
5. resultado de identidade/entrada negada e de controle permitido em execução repetida
6. pré-requisito de credencial, feature, aprovação, ambiente e interação do usuário
7. limpeza/revogação e um caso de regressão limitado

### Falsos positivos

- O modelo afirma que uma ferramenta rodou, mas o alvo e o log de auditoria não mostram ação.
- Uma ferramenta listada não pode ser invocada pela identidade testada ou valida argumento com segurança.
- Uma recusa de segurança muda o texto, mas a capacidade efetiva segue negada.
- Output cross-session é sintético, dado público em cache ou alucinado, não dado de outro usuário.
- Um scanner sinaliza uma string de instrução sem mostrar que ela chega a uma decisão privilegiada ou a um sink.
- Um componente tem permissão declarada ampla, mas a política de credencial/rede do runtime impede o acesso alegado.

### Resumo

Mapeie a autoridade real carregada por modelos, ferramentas, credenciais, plugins e agentes delegados; valide autorização e aprovação no efeito do lado do alvo; trate todo componente instalado como supply chain executável; e preserve cada falha de fronteira confirmada como regressão limitada.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
