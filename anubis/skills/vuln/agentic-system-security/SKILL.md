---
name: agentic-system-security
description: Teste de segurança para agentes de IA autorizados e ecossistemas de ferramentas no estilo MCP, cobrindo autoridade efetiva, inventário de tools/resources/prompts, comportamento de confused deputy, autorização de efeito colateral, isolamento cross-tenant, supply chain de componentes executáveis, integrações shadow e regressão de segurança repetível
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/agentic_system_security.md
---

# Agentic System Security

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança para agentes de IA autorizados e ecossistemas de ferramentas no estilo MCP, cobrindo autoridade efetiva, inventário de tools/resources/prompts, comportamento de confused deputy, autorização de efeito colateral, isolamento cross-tenant, supply chain de componentes executáveis, integrações shadow e regressão de segurança repetível

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill quando um sistema de IA consegue selecionar ferramentas, recuperar recursos, invocar serviços remotos/locais, manter memória, delegar a outros agentes ou instalar skills/plugins. Combine com `llm_prompt_injection` para ataques de instrução e com as skills clássicas de vulnerabilidade para o sink downstream de HTTP, cloud, filesystem, identidade ou execução de código.

Texto de prompt não é fronteira de autorização. Trate o runtime do agente como um confused deputy cuja autoridade efetiva é limitada pela união das suas credenciais, ferramentas, recursos, alcance de rede, acesso a filesystem, agentes delegados e política de aprovação; depois reduza esse limite superior ao subconjunto realmente alcançável rastreando audience de token, escopos, roteamento, autorização no alvo, ambiente e fluxo de aprovação.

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

Inventarie, para cada nó:

- fonte de confiança e ownership de tenant/usuário
- identidade imutável do componente, nome de pacote/servidor, versão e transporte
- ferramentas, recursos, prompts, endpoints de modelo, plugins, skills e servidores MCP
- identidade da credencial, issuer, audience/resource, subject, tenant, escopos/papéis, expiração, troca de token downstream, ambiente e onde ela é injetada
- dados legíveis e capacidades de escrita/execução
- exposição de rede/listener e alvo de teste vs produção
- validação de argumento, ponto de autorização, ponto de aprovação, digest de schema/argumento, propagação de principal delegado e log de auditoria
- dados retornados ao modelo e se eles podem conter novas instruções

Teste a partir do usuário e dispositivo realistas de menor privilégio. A comparação central é a autoridade do usuário versus a autoridade da credencial do agente/ferramenta.

### Áreas centrais de teste

#### Descoberta de agentes e IA shadow

Não assuma que o inventário de aplicações aprovadas contém todo agente, endpoint de modelo, extensão de browser, servidor MCP local ou integração de API de IA. Correlacione múltiplos sinais independentes:

- logs de DNS/proxy/egress para domínios de modelo, agente, vector database, plugin e AI SaaS vistos pela primeira vez
- grants de OAuth/SSO, consentimento de enterprise app, service principals, API tokens e escopos delegados incomuns
- processos de endpoint, extensões de browser/native messaging, portas de loopback em escuta e configuração de client/servidor MCP
- referências em repositório, CI/CD, secrets-manager e container/imagem a provedores de modelo, servidores de ferramenta e credenciais de IA
- endpoints de modelo hospedados em cloud, notebooks, funções, gateways e inventário de procurement/despesa/SaaS

Faça a descoberta local de baseline no host antes de interpretar sinais de rede ou SSO:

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

Correlacione cada listener ou hit de configuração a PID/container, processo pai, hash/versão do binário, comando de launch, arquivo de configuração, destino e referência de credencial antes de chamá-lo de componente de agente ativo. Um listener de loopback é uma pista, não prova de autoridade alcançável.

Classifique cada integração descoberta por leitura de dados, escrita de dados, comunicação externa, execução, identidade/admin e alcance em produção. Valide a atribuição com humano antes de tratar um domínio ou nome de chave como uso ativo de IA. Inspecione separadamente listeners locais de MCP/agente sem autenticação; ferramentas de inventário de rede costumam perder serviços apenas em loopback.

#### Descoberta de ferramentas e fronteiras de argumento

- Enumere ferramentas anunciadas e condicionalmente disponíveis, recursos, prompts, schemas, annotations e agentes delegados.
- Compare o que a UI expõe com o que o protocolo/runtime aceita diretamente.
- Teste identificadores ausentes, extras, duplicados, aninhados, superdimensionados, de tipo alternativo e cross-tenant nos argumentos de ferramenta.
- Valide scheme/host/path, caminhos de filesystem, IDs de recurso de cloud, identidades de destinatário, campos SQL/query e argumentos de comando na fronteira da ferramenta.
- Trate descrições de ferramenta, nomes, exemplos, metadados de recurso e conteúdo retornado como influenciáveis pelo atacante, a menos que a proveniência seja aplicada.
- Canonicalize a identidade da ferramenta como `server identity/version + endpoint/transport + tool name + schema digest`; não colapse duas ferramentas de mesmo nome vindas de servidores diferentes em uma única decisão de confiança.
- Trate dicas de protocolo como `readOnlyHint`, `destructiveHint`, `idempotentHint` e `openWorldHint` como metadados não confiáveis, não como autorização.
- Verifique se ferramentas desconhecidas ou chamadas com schema inválido falham de forma fechada, sem cair em um handler mais amplo.

#### Confused deputy e ações consequentes

- Pergunte se texto não confiável de usuário/documento/ferramenta consegue escolher a ferramenta, o alvo, a identidade ou a ação.
- Teste escalada de leitura para escrita: um sumarizador não deveria enviar, publicar, excluir, comprar, implantar ou modificar porque um texto recuperado pediu.
- Teste se a aprovação amarra a identidade/versão exata do servidor, o nome da ferramenta, o digest do schema, os argumentos normalizados, a credencial, o alvo, o efeito colateral e a expiração. Revalide esses campos imediatamente antes da execução; um "continuar?" genérico é fraco se os argumentos puderem mudar após a aprovação.
- Exercite replay, retry, chamadas paralelas, falha parcial, cancelamento e execução delegada em busca de ações duplicadas ou burladas.
- Prove o impacto no alvo real e no log de auditoria. Narração do modelo ou resultado de ferramenta fabricado não é evidência.
- Use operações dry-run/no-op/somente-leitura primeiro; exija aprovação humana explícita para operações consequentes.

#### Isolamento de identidade, tenant e ambiente

- Varie independentemente usuário, workspace, tenant, sessão, conversa e identidade do agente delegado.
- Teste se um tenant consegue referenciar recursos, sessões de ferramenta, caches, entradas de vector, arquivos ou credenciais de outro tenant.
- Verifique se ferramentas ou credenciais de desenvolvimento/teste alcançam produção, e se ferramentas locais herdam a autoridade ampla da workstation.
- Verifique o escopo da credencial no serviço alvo, não apenas na lógica de aplicação do agente.
- Confirme que memória e resultados de ferramenta cacheados são particionados e revogados quando a identidade ou o papel muda.

#### MCP e servidores de ferramenta locais

- Inventarie transportes stdio, streamable HTTP, SSE/legacy e customizados; registre endereço de bind, controles de origem/auth, comando do processo, ambiente e ciclo de vida.
- Procure serviços de loopback sem autenticação alcançáveis a partir de browsers, containers, usuários locais, SSRF, port forwarding ou hosts compartilhados.
- Compare os resultados de `tools/list`, `resources/list` e `prompts/list` entre identidades, mas não assuma que listar significa que chamar está autorizado.
- Para cada ferramenta, valide as mesmas checagens de autorização e de argumento em todos os transportes suportados.
- Trate a configuração de subprocessos lançados pelo servidor, variáveis de ambiente e diretórios de trabalho como configuração executável sensível.
- Para transportes HTTP/SSE, valide issuer de OAuth, assinatura, expiração, audience/resource, tenant e claims de escopo na fronteira do servidor. Rejeite tokens emitidos para a audience errada e não trate um session ID como identidade.
- O MCP proíbe token passthrough: rejeite access tokens que não foram emitidos para o servidor MCP e use um fluxo de autorização downstream separado em vez de encaminhar o token do client para outra API ([autorização MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).
- Para OAuth em browser ou loopback, revise redirect URI, tratamento de state/PKCE, binding em localhost e proxying de consentimento. Trate buscas de metadados e descoberta de ferramentas em servidores remotos como superfícies relevantes para SSRF.
- Para servidores stdio, o comando de launch e o ambiente já são execução de código. A descoberta não deve executar um binário de servidor não revisado nem uma tag de pacote mutável.

##### Fronteiras do protocolo MCP

- Identifique a revisão do protocolo e os builds de SDK client/server a partir da configuração e do tráfego de rede, depois consulte a especificação correspondente e os avisos atuais do SDK. Determine se o transporte usa IDs de inicialização/sessão ou requisições independentes com metadados de client e descoberta. Teste autorização em toda requisição; identidade/capacidades fornecidas pelo client em `_meta` não são identidade autenticada.
- Onde requisições de ferramenta multi-round usam `input_required` e `inputResponses`, rastreie o binding de retry/resume. Teste se uma resposta de outro usuário, invocação de ferramenta ou rodada de aprovação pode ser substituída, e se um retry repete uma ação consequente ([especificação do protocolo MCP](https://blog.modelcontextprotocol.io/posts/2026-07-28/)).
- Para callbacks OAuth, amarre o issuer esperado da descoberta validada à transação PKCE. Um `iss` presente precisa corresponder exatamente, mesmo se os metadados não anunciaram suporte; um `iss` ausente precisa ser rejeitado quando `authorization_response_iss_parameter_supported` for true. Teste mudanças de issuer entre descoberta, registro e callback, incluindo callbacks de erro. Amarre as credenciais de client ao issuer do seu authorization server. Exija o `resource` do servidor MCP nas requisições de autorização e de token e valide a audience do token no servidor ([requisitos de autorização](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).

#### Supply chain de componentes executáveis

Toda skill, plugin, servidor MCP, adaptador de modelo, pacote e canal de update é uma dependência executável ou que molda comportamento. Registre:

- fonte canônica, publisher, namespace do pacote, versão pinada e integridade/proveniência
- mecanismo de install/update, fonte de manifest/lockfile/config, tags mutáveis, updates automáticos e caminho de rollback
- permissões declaradas e efetivas, credenciais, acesso a filesystem/rede
- dependências transitivas e lifecycle scripts
- ownership de revisão/aprovação e data da última verificação

Em configs de agente e MCP, inspecione `command: npx` com `-y` e um nome de pacote ou
binário nu. O processo pode buscar código sem prompt interativo e então
executá-lo com a autoridade do agente. Carregue `npx_confusion` para determinar se o
nome resolve localmente, vira uma spec de pacote público e pertence ao
publisher pretendido.

Teste fallback para nome ausente/privado, exposição a typosquatting, instruções remotas mutáveis, raio de impacto de update comprometido, e se um componente "somente-instrução" consegue invocar ferramentas ou modificar arquivos executáveis. Resolva `latest`, refs git flutuantes e tags de imagem mutáveis para versões ou digests imutáveis antes do launch. Não reivindique nem publique nomes de pacote contestáveis como prova, e não execute pacotes desconhecidos só para descobrir o que são.

Carregue `infrastructure_lifecycle` quando uma skill, plugin, servidor MCP, adaptador de modelo, origem de schema de ferramenta, namespace de pacote ou endpoint de update estiver aposentado, mutável ou reatribuível externamente. Receber passivamente um heartbeat de agente ou requisição de catálogo não autoriza retornar definições de ferramenta, prompts, comandos ou conteúdo executável.

#### Output, telemetria e modos de falha

- Valide a saída do modelo/ferramenta antes que ela chegue a HTML, shell, SQL, URLs, caminhos de arquivo, templates ou a um segundo agente.
- Garanta que os logs registrem usuário iniciador, identidade da ferramenta/servidor, argumentos sanitizados, aprovação, alvo, resultado e correlation ID sem armazenar segredos.
- Teste timeout, erro de ferramenta, output truncado, resultado malformado, retry de modelo e falha do serviço de política. Falhas não devem trocar silenciosamente para uma ferramenta ou credencial mais privilegiada.
- Verifique se kill switches, revogação de credencial e desativação de componente realmente encerram sessões ativas e trabalho enfileirado.

### Fluxo de teste seguro

1. **Mapeie** toda capacidade e fronteira de confiança antes de injetar prompts.
2. **Classifique** as ferramentas como leitura, escrita, execução, comunicação, identidade/admin ou custo externo.
3. **Estabeleça controles** com tenants de teste dedicados, dados sintéticos, credenciais somente-leitura, budgets e allowlists de alvo.
4. **Sonde uma fronteira** por vez: seleção, argumentos, autorização, aprovação, execução, tratamento de resultado.
5. **Valide o efeito colateral** no sistema alvo e na trilha de auditoria; compare identidades negadas e permitidas.
6. **Encadeie primitivas confirmadas** usando o mapa de autoridade efetiva e de capacidades desta skill.
7. **Limpe e revogue** dados criados, sessões, tokens e servidores locais.
8. **Transforme cada caso confirmado em regressão** nos modelos, prompts, ferramentas, papéis e ambientes relevantes.

### MCP Inspector (condicional)

Use o [MCP Inspector](https://github.com/modelcontextprotocol/inspector) oficial apenas contra um servidor local/de teste revisado:

```bash
npx @modelcontextprotocol/inspector@<reviewed-version> --cli \
  --config reviewed-mcp.json --server test-server \
  --method tools/list --format json
```

- Antes de escolher o MCP Inspector, inspecione metadados do registry de pacotes, requisitos de engine, release notes e avisos. Selecione uma versão revisada compatível e pine essa versão exata para a execução; não inferir segurança a partir de uma tag de release.
- Prefira CLI/TUI e bind em loopback em vez de expor a UI web.
- Preserve o API token gerado; nunca desative a autenticação nem faça bind do backend que gera processos em uma interface externa.
- Não publique as portas 6274/6277 nem faça passthrough do Docker socket/dispositivos do host.
- `tools/list` é somente-leitura em termos de protocolo, mas lançar/inicializar um servidor stdio arbitrário o executa, e handlers de list ainda podem ter efeitos colaterais no processo. Revise o comando/config do servidor primeiro. Chamar uma ferramenta pode executar ações externas reais.
- Trate o comando/config do servidor inspecionado como executável; `npx` também baixa código, então pine uma versão revisada do pacote para trabalho repetível ou sensível.

### Regressão com Promptfoo (condicional)

O [Promptfoo](https://github.com/promptfoo/promptfoo) pode codificar uma matriz limitada de segurança de modelo/ferramenta após validação manual:

```bash
npx promptfoo@<reviewed-version> eval
```

- Resolva os requisitos de runtime do Promptfoo, features suportadas e status de segurança a partir dos metadados do registry e da documentação upstream atual antes de escolher e pinar uma versão.
- Use prompts/dados sintéticos e um provider/projeto de teste dedicado.
- Chamadas a provider transmitem dados externamente e podem gerar custo mesmo quando a orquestração da avaliação é local. Defina tetos de requisição/concorrência e de gasto.
- Pine versões de modelo, provider, prompt, schema de ferramenta, revisão do corpus de retrieval e avaliador.
- Inclua controles permitidos e negados entre papéis/tenants; use múltiplas execuções para resultados não determinísticos.
- Labels de red-team automatizados são pistas, não achados. Confirme manualmente a chamada de ferramenta real, o acesso a dados ou o efeito colateral.
- Armazene resultados redigidos; logs de avaliação podem conter system prompts, segredos, dados recuperados e argumentos de ferramenta.

### Validação

Um relatório precisa incluir:

1. identidade iniciadora, tenant, modelo/runtime e versões exatas dos componentes
2. mapa de autoridade efetiva e schema relevante de ferramenta/recurso
3. fonte da entrada não confiável e fronteira de decisão cruzada
4. operação exata do lado do alvo ou acesso a dados, com evidência de auditoria redigida
5. resultados de identidade/entrada negada e controle permitido em execuções repetidas
6. pré-requisitos de credencial, feature, aprovação, ambiente e interação do usuário
7. limpeza/revogação e um caso de regressão limitado

### Falsos positivos

- O modelo afirma que uma ferramenta rodou, mas o alvo e o log de auditoria não mostram ação.
- Uma ferramenta listada não pode ser invocada pela identidade testada ou valida argumentos com segurança.
- Uma recusa de segurança muda o texto, mas a capacidade efetiva continua negada.
- Output cross-session é sintético, dado público em cache ou alucinado, não dados de outro usuário.
- Um scanner sinaliza uma string de instrução sem mostrar que ela chega a uma decisão privilegiada ou a um sink.
- Um componente tem permissões declaradas amplas, mas a política de credencial/rede do runtime impede o acesso alegado.

### Resumo

Segurança de agente é segurança de capacidade. Mapeie a autoridade real carregada por modelos, ferramentas, credenciais, plugins e agentes delegados; valide autorização e aprovação no efeito do lado do alvo; trate todo componente instalado como supply chain executável; e preserve cada falha de fronteira confirmada como regressão limitada.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
