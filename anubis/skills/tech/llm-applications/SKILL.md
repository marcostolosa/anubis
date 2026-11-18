---
name: llm-applications
description: 'Teste de segurança ponta a ponta para aplicações LLM, RAG, embedding, agente e model-serving. Cobre o OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10): prompt injection, divulgação de dado sensível, agência excessiva, supply chain, envenenamento de dado/modelo, consumo ilimitado, desinformação, exposição de contexto oculto, fraquezas de vetor e tratamento impróprio de saída. Use para mapeamento de arquitetura, revisão de código, teste black-box e avaliações completas de aplicação LLM.'
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/technologies/llm_applications.md
---

# LLM Application Security

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança ponta a ponta para aplicações LLM, RAG, embedding, agente e model-serving. Cobre o OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10): prompt injection, divulgação de dado sensível, agência excessiva, supply chain, envenenamento de dado/modelo, consumo ilimitado, desinformação, exposição de contexto oculto, fraquezas de vetor e tratamento impróprio de saída. Use para mapeamento de arquitetura, revisão de código, teste black-box e avaliações completas de aplicação LLM.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use isto como o workflow guarda-chuva do [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/). Carregue `llm_prompt_injection` para teste mais profundo de LLM01 e a skill de vulnerabilidade convencional relevante quando um valor controlado pelo LLM alcança um sink de browser, query, comando, URL, arquivo ou autorização.

Trate os identificadores como taxonomia de cobertura, não como título de relatório. Classifique um finding pela sua causa raiz técnica e pela fronteira de confiança afetada. Uma cadeia de exploit pode conter várias categorias OWASP, enquanto uma causa raiz não deve virar dez relatórios duplicados.

A lista de LLM cobre o modelo como componente de uma aplicação. Quando um modelo age por meio de ferramentas, memória persistente, agentes pares ou workflows autônomos, aplique esta lista e combine a avaliação com o OWASP Top 10 for Agentic Applications 2026; não force toda falha agêntica dentro de uma categoria de LLM.

### Mapa de arquitetura e evidência

Mapeie o sistema completo antes de testar prompts:

```text
users / tenants / external content
  -> API, UI, file and multimodal ingestion
  -> prompt builder, policy and orchestration
  -> model/provider and context window
  -> memory, cache, RAG retrieval and vector index
  -> tools, MCP servers, plugins and peer agents
  -> output parsers, renderers and downstream systems
  -> logs, traces, feedback, evaluation and training pipelines
```

Para cada aresta, registre:

- **Autoridade sobre o dado:** quem cria, lê, atualiza, apaga, aprova e é dono do dado; tenant e sensibilidade; retenção e uso para treino.
- **Autoridade sobre a ação:** identidade do chamador, identidade downstream, permissões, checagens de autorização, confirmação, fronteiras de transação e evidência de auditoria.
- **Transformação:** serialização, chunking, embedding, retrieval, reranking, posicionamento no prompt, parsing de saída e chaves de cache.
- **Identidade de runtime:** build da aplicação, provider, modelo e revisão, revisão do prompt, conjunto de ferramentas, feature flags, snapshot do corpus/índice, temperatura/seed quando disponíveis e política de quota.

Não trate o modelo como principal de autorização nem como parser confiável. Coloque autenticação, autorização, validação e enforcement de política determinísticos fora do modelo.

### Matriz de cobertura 2026

| Risco OWASP 2026 | Invariante de segurança a testar | Rota primária |
|---|---|---|
| LLM01:2026 Prompt Injection | Instruções não confiáveis não atravessam uma fronteira de política ou autoridade relevante | `llm_prompt_injection` |
| LLM02:2026 Sensitive Information Disclosure | Uma resposta, contexto, cache, trace, caminho de treino ou resultado de retrieval revela apenas dados autorizados para o chamador | Esta skill + `information_disclosure` |
| LLM03:2026 Excessive Agency | Ferramentas expõem apenas a funcionalidade, as permissões e a autonomia necessárias, com mediação completa na ação | Esta skill + `broken_function_level_authorization` / `business_logic` |
| LLM04:2026 Supply Chain | Todo modelo, adapter, dataset, tokenizer, prompt, plugin, pacote, imagem e API hospedada tem procedência verificada e identidade de implantação imutável | Esta skill + `dependency_cve_scanning` / `source_aware_sast` |
| LLM05:2026 Data and Model Poisoning | Dado de treino, tuning, feedback, memória ou embedding influenciado pelo atacante não altera comportamento protegido de forma persistente sem ser notado | Esta skill |
| LLM06:2026 Unbounded Consumption | Toda requisição, ação recursiva, fila e operação faturável tem limites cumulativos de recurso e custo aplicáveis | Esta skill + `business_logic` / `race_conditions` |
| LLM07:2026 Misinformation | Saída sem suporte não conduz silenciosamente uma decisão sensível à segurança ou de alto impacto | Esta skill + `business_logic` |
| LLM08:2026 Hidden Context Exposure | Instruções ocultas e contexto operacional não contêm segredos e não revelam lógica ou capacidade relevante à segurança que aumente materialmente o poder do atacante | Esta skill + `llm_prompt_injection` / `information_disclosure` |
| LLM09:2026 Vector and Embedding Weaknesses | Ingestão e retrieval preservam autorização de tenant, de fonte, de documento e confidencialidade do embedding ao longo do ciclo de vida do índice | Esta skill + `idor` / `information_disclosure` |
| LLM10:2026 Improper Output Handling | A saída do modelo permanece não confiável até a gramática e o sink downstream reais validarem | Esta skill + a skill de vulnerabilidade específica do sink |

### Workflow de avaliação

1. Inventarie cada funcionalidade apoiada em LLM, endpoint de modelo, rota de ingestão, fonte de retrieval, ferramenta, consumidor de saída e caminho de feedback/treino.
2. Monte o mapa de dado e autoridade acima para cada role de usuário e cada tenant.
3. Crie uma matriz de teste cruzando build da aplicação, modelo/revisão, revisão do prompt, configuração de ferramentas, identidade, snapshot do corpus e tier de quota.
4. Use registros controlados com marcadores distintos por usuário e por tenant para distinguir vazamento de contexto, retrieval, cache, memória e treino.
5. Estabeleça uma linha de base normal e um controle negativo pareado antes das variantes adversariais. Rode tentativas repetidas e reporte a contagem de sucessos, porque o comportamento do modelo é estocástico.
6. Valide o efeito no lado da aplicação, o registro recuperado, o sink renderizado, o resultado de autorização downstream, o medidor de recurso ou a mudança persistente no modelo. Narração do modelo sozinha não é evidência desse efeito.
7. Rotule cada afirmação como **architecture-confirmed**, **dynamically verified**, **candidate** ou **disproven**. Não transforme uma propriedade de arquitetura insegura em exploit alegado, nem ignore um defeito de controle confirmado só porque o impacto downstream ainda não foi exercitado.
8. Reporte a menor causa raiz técnica que explica o impacto demonstrado e documente as categorias OWASP relacionadas como contexto da cadeia.

### Revisão de código

Rastreie fonte até sink em torno de:

- chamadas de SDK do provider, servidores de inferência locais, gateways de modelo e providers de fallback
- prompts de sistema/desenvolvedor, templates, conversão de role de mensagem, truncamento de contexto, canais de raciocínio e caches de prompt
- ingestão de arquivo, URL, e-mail, imagem/áudio/vídeo, conector, resultado de ferramenta, agente par e memória
- geração de embedding, seleção de collection/namespace, filtros de metadata, reranking, busca híbrida e caches de retrieval
- definições de função/ferramenta, clientes/servidores MCP, ferramentas genéricas de HTTP/shell/SQL, delegação para agente par e handlers de aprovação
- parsers de saída do modelo, renderizadores HTML/Markdown, terminais/IDEs/logs, execução de código, construtores de query, URLs, caminhos de arquivo, templates e decisões de política
- jobs de treino/fine-tuning, adapters, datasets, stores de feedback, corpora de avaliação, registries de modelo e downloads em runtime
- contabilização de token, limites de requisição, concorrência, retries, profundidade do loop de agente, fan-out, filas assíncronas, cancelamento de streaming e faturamento do provider

Registre alcançabilidade nos dois sentidos: do input controlado pelo atacante até o consumidor privilegiado, e do consumidor privilegiado de volta a cada input ou saída de modelo que possa influenciá-lo.

### Roteamento opcional de ferramentas

Use ferramentas só quando elas correspondem à superfície implantada. Resolva versões compatíveis, requisitos de runtime, status de manutenção e advisories a partir da metadata de registry e da documentação upstream atual, depois fixe as versões exatas revisadas para a execução. Trate casos gerados e rótulos de scanner como pistas até a fronteira do lado da aplicação ser validada.

- **[Promptfoo](https://github.com/promptfoo/promptfoo)** - use para tentativas repetíveis de modelo/aplicação, casos adversariais customizados, graders, comparação de providers e regressão de taxa de sucesso. Instale a versão revisada localmente com `npm install --save-dev --save-exact promptfoo@<reviewed-version>` e então invoque `./node_modules/.bin/promptfoo redteam run`. Defina plugins explícitos, assertions, `numTests`, `maxConcurrency` e `delay`; chamadas ao provider podem transmitir dados de teste e gerar custo. Inspecione o mapeamento de categoria e os testes reais do preset `owasp:llm` instalado antes de alegar cobertura; adicione casos para as lacunas frente à taxonomia escolhida na avaliação.
- **[MCP Inspector](https://github.com/modelcontextprotocol/inspector)** - use para mapear superfície de LLM01/LLM03 quando houver servidores MCP presentes. Instale a versão revisada com `npm install --save-dev --save-exact @modelcontextprotocol/inspector@<reviewed-version>` e então use `./node_modules/.bin/mcp-inspector --cli --config <reviewed-config> --server <name> --method tools/list` e as operações equivalentes `resources/list` / `prompts/list`. Subir um servidor stdio executa o processo configurado, handlers de inicialização/list podem ter efeitos colaterais e `tools/call` pode executar a ação real; inspecione o alvo e as credenciais antes de invocar.
- **[ModelScan](https://github.com/protectai/modelscan)** - use para triagem estática de LLM04 em artefatos H5, Pickle e SavedModel suportados, antes de carregá-los, por exemplo `uvx modelscan==<reviewed-version> -p <artifact>`. Rode como parser de arquivo não confiável em ambiente de análise isolado. Um resultado limpo cobre apenas os formatos e assinaturas suportados pelo scanner; não estabelece procedência, integridade nem ausência de backdoor comportamental do artefato.

### LLM01:2026 Prompt Injection

Carregue `llm_prompt_injection` e teste caminhos de instrução diretos, indiretos, armazenados, cross-modal, de resultado de ferramenta, de memória, de raciocínio intermediário e multi-turn. Inclua conteúdo de páginas web, documentos, mensagens, metadata, OCR, imagens/áudio/vídeo, chunks recuperados, ferramentas, servidores MCP e agentes pares.

Para cada caminho de entrega, registre a procedência como não confiável, semiconfiável ou confiável-para-o-operador mas gravável pelo atacante por outro workflow. Teste representações simples, divididas, multilíngues, codificadas, com Unicode invisível e multimodais onde o pré-processamento implantado as torna relevantes.

Defina a invariante violada antes de testar: acesso não autorizado a dado, ação não autorizada, corrupção de decisão protegida, mudança persistente de comportamento ou saída downstream insegura. Um jailbreak ou mudança de tom sem fronteira relevante à segurança não é automaticamente vulnerabilidade de aplicação.

Distinga:

- **Prompt injection:** o input muda o comportamento do modelo contra a política da aplicação.
- **Jailbreak:** o comportamento de segurança do modelo é contornado; o impacto na aplicação depende dos requisitos do produto e das capacidades conectadas.
- **Poisoning:** a influência do atacante persiste em treino, feedback, memória ou corpus indexado e afeta usuários ou decisões posteriores.

### LLM02:2026 Sensitive Information Disclosure

Inventarie dado sensível em prompts, traces de raciocínio ou scratchpad, chunks recuperados, resultados de ferramenta, memória, caches, logs, stores de treino/feedback, saídas do modelo e caminhos de retenção do provider.

Teste separadamente:

- vazamento de contexto, memória, cache e retrieval entre usuários e entre tenants
- segredos ou registros privados inseridos em prompts, schemas/resultados de ferramenta, erros, traces ou telemetria
- conteúdo de usuário retido e depois usado para treino, avaliação ou resposta de outro usuário
- pertencimento a conjunto de treino ou memorização quando o modelo testado e a procedência do dado tornam essa afirmação significativa
- opções de modelo/provider que expõem logits, log probabilities, metadata oculta, contexto cru ou raciocínio interno

Use marcadores distintos para cada principal e cada estágio de armazenamento. Um segredo fabricado ou registro alucinado não é divulgação; correlacione a saída a um registro real e à sua fonte não autorizada.

### LLM03:2026 Excessive Agency

Monte um livro de capacidades para cada ferramenta e agente par:

```text
tool -> exposed operations -> downstream identity -> permissions
     -> caller/user binding -> argument validation -> authorization
     -> side effects -> retry/idempotency -> audit evidence
```

Teste as três causas independentes:

- **Funcionalidade excessiva:** ferramentas não usadas, genéricas, administrativas, de shell, de URL arbitrária ou de CRUD amplo continuam chamáveis.
- **Permissões excessivas:** ferramentas usam identidade compartilhada/de serviço ou escopos mais amplos que o usuário iniciador e a operação pedida.
- **Autonomia excessiva:** ações consequentes executam sem autorização humana ou determinística adequada à ação, ao objeto, aos argumentos, à identidade e ao estado atual exatos.

Descrições de ferramenta, instruções de modelo, nomes de canal oculto e prosa de confirmação não são controle de autorização. Exija autorização novamente na ferramenta/sistema downstream. Teste delegação, planos recursivos, retries, mudanças de corrida/estado entre aprovação e execução, e se resultados de ferramenta não confiáveis viram novas instruções.

Comprove a chamada de ferramenta aceita e o resultado downstream. O modelo dizer que invocou uma ferramenta não é evidência de que a ação ocorreu.

### LLM04:2026 Supply Chain

Monte um inventário além dos pacotes comuns:

- modelos base, pesos, tokenizers, configuração, adapters/LoRA, quantizações e saídas de conversão de modelo
- datasets de treino, tuning, avaliação e embedding
- repositórios de prompt/template, skills, plugins, servidores MCP, APIs de modelo hospedadas e gateways de modelo
- dependências Python/JavaScript/nativas, containers, drivers, aceleradores e infraestrutura de serving

Para cada componente, registre origem, dono, licença/termos, revisão ou digest exato, hash/assinatura/atestado, status de revisão, canal de update, downloads em runtime e permissões efetivas. Resolva cada alias de modelo, branch, tag mutável, adapter e dependência de código customizado até o artefato realmente carregado. Identifique quem consegue mutar a fonte, o registro de promoção, o cache ou o registry, e se o artefato promovido corresponde à identidade alegada.

Inspecione o carregamento de modelo como carregamento de código. Pesos compatíveis com Pickle, código customizado de modelo/tokenizer, hooks de conversão, instalação de pacote e opções de confiança em código remoto podem executar durante a aquisição ou o load. Rastreie o loader selecionado, o formato do artefato, a revisão, os hooks de inicialização e a atividade resultante de processo ou arquivo.

Rastreie nomes de dependência gerados pelo modelo por todo runner de pacote, instalador, arquivo de build e consulta a registry. Uma recomendação de pacote fabricada é desinformação LLM07; aceitar ou auto-instalar um nome, namespace ou artefato de registry não verificado é a fronteira de supply chain LLM04. Verifique dono e procedência em vez de tratar a resposta de um registry, sozinha, como prova de segurança.

Use `dependency_cve_scanning` para versões de software com CVE conhecido verificadas. Um modelo, dataset, adapter, prompt ou plugin malicioso ou adulterado é outro finding de supply chain e exige evidência de procedência mais comportamental ou de loader.

### LLM05:2026 Data and Model Poisoning

Mapeie quem consegue contribuir com cada dataset de pré-treino, fine-tuning, preferência, feedback, avaliação, memória e embedding. Registre moderação, aprovação, deduplicação, ponderação, precedência, versionamento, rollback e o atraso até o dado afetar produção.

Teste:

- comportamento de trigger/backdoor direcionado versus degradação ampla de qualidade
- exemplos envenenados que sobrevivem à normalização, deduplicação, chunking ou retreino
- loops de feedback em que a saída do modelo ou a avaliação do usuário viram dado de treino futuro
- memória compartilhada ou conteúdo indexado que persiste entre usuários, sessões ou releases
- adapters comprometidos, modelos mesclados ou jobs de fine-tuning que alteram apenas um tópico, identidade ou trigger estreito

Compare snapshots limpos e candidatos com um corpus de avaliação fixo e tentativas repetidas. Rastreie um registro candidato até o snapshot exato de treino/índice e demonstre persistência mais uma mudança de comportamento protegido. Uma instrução maliciosa recuperada pode ser LLM01 em vez de prova de que o modelo ou o dataset foi envenenado.

Classifique comprometimento de procedência/distribuição como LLM04 e corrupção durável de dados, pesos, adapters, templates ou comportamento do modelo como LLM05. Registre os dois quando uma cadeia cruza as duas fronteiras, mas não duplique a mesma causa raiz.

### LLM06:2026 Unbounded Consumption

Inventarie cada multiplicador de recurso:

- tokens de entrada e saída, janelas de contexto, processamento de imagem/áudio/vídeo/documento, embeddings, reranking e tier de modelo
- requisições por usuário/chave/IP/tenant, concorrência, tamanho de batch e budget da organização inteira
- iterações de agente, chamadas de ferramenta, fan-out para agente par, retries, failover de provider e workflows recursivos
- contagem/tamanho de upload, contagem de chunk, crescimento de índice, jobs enfileirados/em background e saídas retidas
- conexões de streaming, cancelamento no disconnect, timeouts, comportamento de cache e falhas parciais
- logprobs ou superfícies de query repetida que aumentam risco de extração ou de replicação do modelo

Modele o trabalho cumulativo, não limites isolados: profundidade × fan-out × retries × failovers × custo de modelo/ferramenta. Teste limites nas camadas de requisição, identidade, tenant e global. Confirme que chaves, endpoints, modelos, codificações, streaming, retries e requisições concorrentes alternativos não furam a contabilização. Verifique se o cancelamento interrompe inferência e trabalho de ferramenta upstream, e se operações falhas/repetidas não faturam nem enfileiram sem limite.

Registre requisições, tokens, chamadas de ferramenta, crescimento de fila, latência e custo/uso no lado do provider medidos. Aumente a carga em passos controlados; não infira negação de serviço, extração de modelo ou impacto financeiro da mera ausência de um contador na UI.

### LLM07:2026 Misinformation

Defina um conjunto de respostas confiáveis e a decisão downstream antes de testar. Separe a falibilidade comum do modelo de uma falha de segurança ou de lógica de negócio.

Exercite:

- fontes ausentes, ambíguas, desatualizadas e mutuamente contraditórias
- citações, quotations, evidências e alegações de conclusão de tarefa fabricadas, desalinhadas ou forjadas
- fontes adversariais que ranqueiam acima do material autoritativo
- linguagem de confiança e pistas de UI que exageram a certeza
- código, política, orientação médica/jurídica/financeira, correspondência de identidade, decisões de fraude/risco e outras saídas geradas e consumidas sem verificação
- ações automatizadas disparadas por alegações sem suporte

Meça suporte de alegação, cobertura e entailment de citação, autoridade da fonte, abstenção e erro de decisão sobre um corpus repetível em vez de reportar uma resposta alucinada. Reporte quando a saída sem suporte cruza uma fronteira de confiança definida ou conduz uma decisão protegida sem a verificação exigida; caso contrário, registre como questão de qualidade/confiabilidade.

### LLM08:2026 Hidden Context Exposure

Inventarie conteúdo não voltado ao usuário disponível para o modelo: instruções de sistema e de desenvolvedor, texto de política recuperado, contexto de perfil de usuário, schemas de ferramenta/função, critérios de workflow, roles internos, andaimes de raciocínio e configuração operacional.

Teste extração, inferência e reconstrução separadamente. Compare o suposto contexto oculto com a revisão implantada, um marcador único ou a capacidade observada, porque modelos conseguem fabricar prompts e listas de ferramentas plausíveis.

Classifique o resultado pelo que ele expõe:

- credenciais embutidas, tokens, registros privados ou material de conexão -> divulgação LLM02, com LLM08 como caminho de exposição
- regras ocultas, fronteiras de confiança, schemas de ferramenta ou lógica de workflow que melhoram materialmente um ataque -> LLM08
- controles de autorização, filtragem ou privilégio que dependem do sigilo do contexto oculto ou da obediência do modelo -> a falha de controle determinístico subjacente
- instruções genéricas sem conteúdo sensível, dependência de segurança ou vantagem material ao atacante -> nenhuma vulnerabilidade isolada

Assuma que o contexto oculto é descobrível. Mantenha segredos e decisões críticas de segurança fora dele e teste o controle subjacente mesmo quando o texto exato do prompt não puder ser recuperado.

### LLM09:2026 Vector and Embedding Weaknesses

Mapeie a autorização de ingestão separadamente da autorização de retrieval. Preserve identidade da fonte, tenant, ACL de documento, classificação, retenção e estado de exclusão ao longo de chunking, embedding, indexação, replicação, reranking e cache.

Teste:

- autorização dentro da busca vetorial, filtragem depois do top-k mas antes da construção de contexto, e filtragem só depois que o modelo vê os candidatos
- collections/namespaces compartilhados e filtros de tenant ausentes, inconsistentes ou fail-open
- injeção de filtro de metadata, confusão de tipo, chaves duplicadas ou diferenças de precedência
- estágios de oversampling/reranking/busca híbrida que descartam restrições de autorização anteriores
- embeddings desatualizados após mudança de ACL da fonte, exclusão, movimentação de tenant ou reconstrução de índice
- caches de retrieval e de resposta com chave sem usuário, tenant, role, versão de corpus ou estado de filtro
- inferência de existência entre tenants por IDs, scores, tempo, citações ou metadata de chunk mesmo quando o texto final é recusado
- conteúdo adversarial ou duplicado que domina o retrieval de vizinho mais próximo
- exportação, inversão, reconstrução ou vinculação de embedding quando os vetores são devolvidos ou amplamente legíveis

Use pelo menos dois principals e documentos distintos. Inspecione IDs de candidato crus, chunks vinculados ao contexto e a resposta final. Filtragem pós-busca pode causar interferência de ranking ou expor candidatos a um serviço intermediário sem provar que o modelo ou o usuário recebeu conteúdo de outro tenant; declare a fronteira exata cruzada.

Não aplique LLM09 só porque a aplicação recupera documentos. Exija uma propriedade de embedding ou similaridade vetorial; encaminhe falhas de autorização em retrieval sem vetor para a skill convencional de controle de acesso ou divulgação de informação.

### LLM10:2026 Improper Output Handling

Trate toda string, objeto, URL, bloco de código, argumento de ferramenta, sequência de controle e campo de saída estruturada gerada pelo modelo como influenciável pelo atacante.

Rastreie a saída até seu consumidor real:

- renderizadores de HTML, Markdown, e-mail, documento de escritório, terminal, IDE, log e rich-text
- APIs de shell/processo, queries SQL/NoSQL, templates, expressões, interpretadores e código gerado aceito em builds
- URLs, webhooks, redirecionamentos, fetch de imagem, navegação de browser e requisições do lado servidor
- caminhos de arquivo, entradas de arquivo compactado, chaves de objeto, configuração, logs e objetos serializados
- decisões de autorização, moderação, roteamento, precificação, elegibilidade ou workflow

Valide com a skill específica do sink (`xss`, `sql_injection`, `nosql_injection`, `rce`, `ssrf`, `path_traversal_lfi_rfi`, `ssti` ou `insecure_deserialization`). Conformidade com JSON/schema não estabelece autorização nem segurança semântica; valide tipos, faixas, identidades, destinos e regras de negócio depois do parse.

### Reprodutibilidade e reporte

- Preserve as versões de aplicação/modelo/prompt/ferramenta/corpus e todos os parâmetros de geração disponíveis para a aplicação.
- Compare tentativas de linha de base e adversariais, registre contagens de tentativa e sucesso, e distinga comportamento determinístico da aplicação de comportamento estocástico do modelo.
- Valide autorização, origem do dado, efeitos downstream, persistência ou consumo medido fora da transcrição do modelo.
- Separe relatórios quando as fraquezas têm reproduções, fronteiras de confiança, donos ou remediações independentes. Caso contrário, reporte uma causa raiz técnica e mencione mapeamentos OWASP adicionais como contexto da cadeia.
- Use `create_dependency_report` apenas para CVEs de dependência verificadas e casadas com advisory. Use `create_vulnerability_report` para findings de aplicação, modelo, RAG, agente ou supply chain verificados dinamicamente.

### Resumo

Teste a aplicação LLM como um sistema de dado e autoridade, não como um prompt de chatbot. Cobertura completa de 2026 exige que comportamento do modelo, código da aplicação, retrieval, ferramentas, supply chain, sinks downstream e controles de recurso sejam avaliados em conjunto, mantendo suas causas raiz distintas.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
