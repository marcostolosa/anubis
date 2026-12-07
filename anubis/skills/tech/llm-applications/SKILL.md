---
name: llm-applications
description: 'Avaliação ponta a ponta de aplicações LLM, RAG, embedding, agente e model-serving, alinhada ao OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10): prompt injection, divulgação de dado sensível, agência excessiva, supply chain, envenenamento de dado/modelo, consumo ilimitado, desinformação, exposição de contexto oculto, fraquezas de vetor e tratamento impróprio de saída. Serve para mapeamento de arquitetura, revisão de código, teste black-box e avaliação completa.'
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# LLM Application Security

> Só com autorização. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo não está in-scope, pare.

## Quando usar
Use quando o alvo embute um LLM numa aplicação: chat, RAG, embedding, agente ou
model-serving. É o workflow guarda-chuva do [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/).
Carregue `llm_prompt_injection` para testar LLM01 a fundo, e a skill de
vulnerabilidade convencional cabível sempre que um valor controlado pelo LLM chega a
um sink de browser, query, comando, URL, arquivo ou autorização. Regra prática: o
LLM é só mais um input não confiável; o impacto real mora no sink downstream, e é lá
que a prova se fecha.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); confirme o
  alvo in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Trate os identificadores OWASP como taxonomia de cobertura, não como título de relatório. Classifique cada finding pela causa raiz técnica e pela fronteira de confiança atingida: uma cadeia de exploit pode cruzar várias categorias, mas uma causa raiz não vira dez relatórios duplicados. Quando o modelo age por ferramentas, memória persistente, agentes pares ou workflows autônomos, aplique esta lista junto com o OWASP Top 10 for Agentic Applications 2026 - não force toda falha agêntica numa categoria de LLM. O erro mais comum de quem testa LLM é reportar comportamento do modelo (jailbreak, mudança de tom) como se fosse vulnerabilidade de aplicação; aqui o critério é sempre a invariante de segurança violada, não a reação do modelo.

### Mapa de arquitetura e evidência

Mapeie o sistema inteiro antes de testar prompt:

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

Em cada aresta, registre:

- **Autoridade sobre o dado:** quem cria, lê, atualiza, apaga, aprova e é dono; tenant e sensibilidade; retenção e uso para treino.
- **Autoridade sobre a ação:** identidade do chamador e downstream, permissões, checagens de autorização, confirmação, fronteira de transação e evidência de auditoria.
- **Transformação:** serialização, chunking, embedding, retrieval, reranking, posição no prompt, parsing de saída e chaves de cache.
- **Identidade de runtime:** build da app, provider, modelo e revisão, revisão do prompt, conjunto de ferramentas, feature flags, snapshot do corpus/índice, temperatura/seed quando disponíveis e política de quota.

Não trate o modelo como principal de autorização nem como parser confiável. Autenticação, autorização, validação e enforcement de política determinísticos ficam fora do modelo - se a única barreira entre o atacante e o efeito é o modelo "obedecer", a barreira não existe.

### Matriz de cobertura 2026

| Risco OWASP 2026 | Invariante de segurança a testar | Rota primária |
|---|---|---|
| LLM01:2026 Prompt Injection | Instrução não confiável não atravessa uma fronteira de política ou autoridade relevante | `llm_prompt_injection` |
| LLM02:2026 Sensitive Information Disclosure | Resposta, contexto, cache, trace, caminho de treino ou resultado de retrieval revela só dado autorizado para o chamador | Esta skill + `information_disclosure` |
| LLM03:2026 Excessive Agency | Ferramentas expõem só a funcionalidade, as permissões e a autonomia necessárias, com mediação completa na ação | Esta skill + `broken_function_level_authorization` / `business_logic` |
| LLM04:2026 Supply Chain | Todo modelo, adapter, dataset, tokenizer, prompt, plugin, pacote, imagem e API hospedada tem procedência verificada e identidade de implantação imutável | Esta skill + `dependency_cve_scanning` / `source_aware_sast` |
| LLM05:2026 Data and Model Poisoning | Dado de treino, tuning, feedback, memória ou embedding influenciado pelo atacante não altera comportamento protegido de forma persistente e despercebida | Esta skill |
| LLM06:2026 Unbounded Consumption | Toda requisição, ação recursiva, fila e operação faturável tem limite cumulativo de recurso e custo aplicável | Esta skill + `business_logic` / `race_conditions` |
| LLM07:2026 Misinformation | Saída sem suporte não conduz silenciosamente uma decisão sensível à segurança ou de alto impacto | Esta skill + `business_logic` |
| LLM08:2026 Hidden Context Exposure | Instrução oculta e contexto operacional não contêm segredo e não revelam lógica ou capacidade relevante à segurança que aumente materialmente o poder do atacante | Esta skill + `llm_prompt_injection` / `information_disclosure` |
| LLM09:2026 Vector and Embedding Weaknesses | Ingestão e retrieval preservam autorização de tenant, fonte e documento e a confidencialidade do embedding por todo o ciclo de vida do índice | Esta skill + `idor` / `information_disclosure` |
| LLM10:2026 Improper Output Handling | A saída do modelo segue não confiável até a gramática e o sink downstream reais a validarem | Esta skill + a skill de vulnerabilidade específica do sink |

A coluna "invariante" é o que você tenta quebrar; a coluna "rota primária" diz com qual skill parceira a prova se fecha. Use a tabela como checklist de cobertura, não como índice de relatório.

### Workflow de avaliação

1. Inventarie cada feature apoiada em LLM, endpoint de modelo, rota de ingestão, fonte de retrieval, ferramenta, consumidor de saída e caminho de feedback/treino.
2. Monte o mapa de dado e autoridade acima para cada role de usuário e cada tenant.
3. Crie uma matriz cruzando build da app, modelo/revisão, revisão do prompt, config de ferramentas, identidade, snapshot do corpus e tier de quota.
4. Use registros controlados com marcadores distintos por usuário e por tenant, para separar vazamento de contexto, retrieval, cache, memória e treino.
5. Estabeleça uma linha de base normal e um controle negativo pareado antes das variantes adversariais. Repita as tentativas e reporte a contagem de sucessos - o comportamento do modelo é estocástico.
6. Valide o efeito no lado da aplicação: o registro recuperado, o sink renderizado, o resultado de autorização downstream, o medidor de recurso ou a mudança persistente no modelo. Narração do modelo, sozinha, não é evidência disso.
7. Rotule cada afirmação como **architecture-confirmed**, **dynamically verified**, **candidate** ou **disproven**. Não transforme uma propriedade de arquitetura insegura em exploit alegado, nem ignore um defeito de controle confirmado só porque o impacto downstream ainda não foi exercitado.
8. Reporte a menor causa raiz técnica que explica o impacto demonstrado e cite as categorias OWASP relacionadas como contexto da cadeia.

O passo 5 é o que separa trabalho sério de anedota: como o modelo é estocástico, uma tentativa que funcionou uma vez não prova nada sem a contagem de sucessos sobre a linha de base e o controle negativo.

### Revisão de código

Rastreie fonte até sink em torno de:

- chamadas de SDK do provider, servidores de inferência locais, gateways de modelo e providers de fallback
- prompt de sistema/desenvolvedor, templates, conversão de role de mensagem, truncamento de contexto, canais de raciocínio e cache de prompt
- ingestão de arquivo, URL, e-mail, imagem/áudio/vídeo, conector, resultado de ferramenta, agente par e memória
- geração de embedding, seleção de collection/namespace, filtros de metadata, reranking, busca híbrida e cache de retrieval
- definições de função/ferramenta, clients/servers MCP, ferramentas genéricas de HTTP/shell/SQL, delegação a agente par e handlers de aprovação
- parsers de saída, renderizadores HTML/Markdown, terminal/IDE/logs, execução de código, construtor de query, URL, caminho de arquivo, template e decisão de política
- jobs de treino/fine-tuning, adapters, datasets, store de feedback, corpus de avaliação, registry de modelo e download em runtime
- contabilização de token, limite de requisição, concorrência, retry, profundidade do loop de agente, fan-out, fila assíncrona, cancelamento de streaming e faturamento do provider

Registre alcançabilidade nos dois sentidos: do input controlado até o consumidor privilegiado, e do consumidor privilegiado de volta a cada input ou saída que o influencie. O caminho reverso é o que pega a fonte de injeção que não estava óbvia na leitura direta.

### Roteamento opcional de ferramentas

Use ferramenta só quando ela casa com a superfície implantada. Resolva versão compatível, requisito de runtime, status de manutenção e advisory a partir da metadata de registry e da doc upstream atual; depois fixe a versão exata revisada para a execução. Caso gerado e rótulo de scanner são pistas até a fronteira do lado da aplicação ser validada - nenhuma ferramenta aqui substitui a confirmação do efeito no sink.

- **[Promptfoo](https://github.com/promptfoo/promptfoo)** - tentativas repetíveis de modelo/app, casos adversariais, graders, comparação de providers e regressão de taxa de sucesso. Instale a versão revisada com `npm install --save-dev --save-exact promptfoo@<reviewed-version>` e invoque `./node_modules/.bin/promptfoo redteam run`. Defina plugins, assertions, `numTests`, `maxConcurrency` e `delay`; chamadas ao provider podem transmitir dado de teste e gerar custo. Inspecione o mapeamento de categoria e os testes reais do preset `owasp:llm` instalado antes de alegar cobertura e cubra as lacunas frente à taxonomia escolhida.
- **[MCP Inspector](https://github.com/modelcontextprotocol/inspector)** - mapeia superfície de LLM01/LLM03 quando há servidores MCP. Instale com `npm install --save-dev --save-exact @modelcontextprotocol/inspector@<reviewed-version>` e use `./node_modules/.bin/mcp-inspector --cli --config <reviewed-config> --server <name> --method tools/list` e os equivalentes `resources/list` / `prompts/list`. Subir um servidor stdio executa o processo configurado, handlers de init/list podem ter efeito colateral e `tools/call` pode executar a ação real; inspecione alvo e credencial antes de invocar.
- **[ModelScan](https://github.com/protectai/modelscan)** - triagem estática de LLM04 em artefatos H5, Pickle e SavedModel suportados, antes de carregá-los: `uvx modelscan==<reviewed-version> -p <artifact>`. Rode como parser de arquivo não confiável, em ambiente isolado. Resultado limpo cobre só os formatos/assinaturas suportados; não estabelece procedência, integridade nem ausência de backdoor comportamental.

### LLM01:2026 Prompt Injection

Carregue `llm_prompt_injection` e teste os caminhos de instrução direto, indireto, armazenado, cross-modal, de resultado de ferramenta, de memória, de raciocínio intermediário e multi-turn. Inclua página web, documento, mensagem, metadata, OCR, imagem/áudio/vídeo, chunk recuperado, ferramenta, servidor MCP e agente par. Para cada caminho de entrega, registre a procedência como não confiável, semiconfiável ou confiável-para-o-operador mas gravável pelo atacante por outro workflow. Teste representações simples, divididas, multilíngues, codificadas, com Unicode invisível e multimodais onde o pré-processamento as torna relevantes.

Defina a invariante violada antes de testar: acesso não autorizado a dado, ação não autorizada, corrupção de decisão protegida, mudança persistente de comportamento ou saída downstream insegura. Jailbreak ou mudança de tom sem fronteira relevante à segurança não é automaticamente vulnerabilidade de aplicação. Distinga **prompt injection** (o input muda o comportamento contra a política da app), **jailbreak** (o comportamento de segurança do modelo é contornado; o impacto depende do produto e das capacidades conectadas) e **poisoning** (a influência persiste em treino, feedback, memória ou corpus indexado e afeta usuários/decisões posteriores). Essa distinção é o que decide em qual categoria o finding cai e se ele é finding.

### LLM02:2026 Sensitive Information Disclosure

Inventarie dado sensível em prompt, trace de raciocínio ou scratchpad, chunk recuperado, resultado de ferramenta, memória, cache, log, store de treino/feedback, saída do modelo e caminho de retenção do provider. Teste separadamente: vazamento de contexto/memória/cache/retrieval entre usuários e entre tenants; segredo ou registro privado inserido em prompt, schema/resultado de ferramenta, erro, trace ou telemetria; conteúdo de usuário retido e depois usado para treino, avaliação ou resposta de outro usuário; pertencimento a conjunto de treino ou memorização quando o modelo e a procedência do dado tornam isso significativo; e opções de modelo/provider que expõem logits, log probabilities, metadata oculta, contexto cru ou raciocínio interno. Use marcador distinto por principal e por estágio de armazenamento. Segredo fabricado ou registro alucinado não é divulgação - correlacione a saída a um registro real e à sua fonte não autorizada; sem essa correlação, é alucinação, não vazamento.

### LLM03:2026 Excessive Agency

Monte um livro de capacidades por ferramenta e por agente par:

```text
tool -> exposed operations -> downstream identity -> permissions
     -> caller/user binding -> argument validation -> authorization
     -> side effects -> retry/idempotency -> audit evidence
```

Teste as três causas independentes: **funcionalidade excessiva** (ferramenta não usada, genérica, administrativa, de shell, de URL arbitrária ou de CRUD amplo ainda chamável), **permissões excessivas** (ferramenta com identidade compartilhada/de serviço ou escopo maior que o do usuário iniciador e a operação pedida) e **autonomia excessiva** (ação consequente executada sem autorização humana ou determinística adequada à ação, objeto, argumentos, identidade e estado atuais exatos). Descrição de ferramenta, instrução de modelo, nome de canal oculto e prosa de confirmação não são controle de autorização - exija authz de novo na ferramenta/sistema downstream. Teste delegação, planos recursivos, retry, corrida/mudança de estado entre aprovação e execução, e se resultado de ferramenta não confiável vira nova instrução. Comprove a chamada aceita e o resultado downstream; o modelo dizer que invocou uma ferramenta não prova que a ação ocorreu.

### LLM04:2026 Supply Chain

Inventarie além dos pacotes comuns: modelo base, pesos, tokenizer, config, adapter/LoRA, quantização e saída de conversão de modelo; dataset de treino, tuning, avaliação e embedding; repositório de prompt/template, skills, plugin, servidor MCP, API de modelo hospedada e gateway de modelo; dependência Python/JS/nativa, container, driver, acelerador e infra de serving. Para cada componente, registre origem, dono, licença/termos, revisão ou digest exato, hash/assinatura/atestado, status de revisão, canal de update, download em runtime e permissões efetivas. Resolva cada alias de modelo, branch, tag mutável, adapter e dependência de código customizado até o artefato realmente carregado, e identifique quem consegue mutar a fonte, o registro de promoção, o cache ou o registry.

Inspecione o carregamento de modelo como carregamento de código: pesos compatíveis com Pickle, código customizado de modelo/tokenizer, hook de conversão, instalação de pacote e opção de confiança em código remoto podem executar durante a aquisição ou o load. Rastreie o loader escolhido, o formato do artefato, a revisão, os hooks de init e a atividade de processo/arquivo resultante.

Rastreie nome de dependência gerado pelo modelo por todo runner de pacote, instalador, arquivo de build e consulta a registry. Recomendação de pacote fabricada é desinformação LLM07; aceitar ou auto-instalar nome, namespace ou artefato de registry não verificado é a fronteira de supply chain LLM04. Verifique dono e procedência em vez de tratar a resposta de um registry como prova de segurança. Use `dependency_cve_scanning` para software com CVE conhecido verificado; modelo, dataset, adapter, prompt ou plugin malicioso/adulterado é outro finding de supply chain e exige evidência de procedência mais comportamental ou de loader.

### LLM05:2026 Data and Model Poisoning

Mapeie quem contribui com cada dataset de pré-treino, fine-tuning, preferência, feedback, avaliação, memória e embedding. Registre moderação, aprovação, deduplicação, ponderação, precedência, versionamento, rollback e o atraso até o dado chegar à produção. Teste: comportamento de trigger/backdoor direcionado vs degradação ampla de qualidade; exemplo envenenado que sobrevive a normalização, dedup, chunking ou retreino; loop de feedback em que saída do modelo ou avaliação do usuário viram treino futuro; memória compartilhada ou conteúdo indexado persistente entre usuários/sessões/releases; adapter comprometido, modelo mesclado ou fine-tuning que altera só um tópico, identidade ou trigger estreito.

Compare snapshot limpo e candidato num corpus de avaliação fixo com tentativas repetidas. Rastreie um registro candidato até o snapshot exato de treino/índice e demonstre persistência mais mudança de comportamento protegido. Instrução maliciosa recuperada pode ser LLM01, não prova de envenenamento. Classifique comprometimento de procedência/distribuição como LLM04 e corrupção durável de dado, pesos, adapter, template ou comportamento como LLM05; registre os dois quando a cadeia cruza ambos, sem duplicar a causa raiz.

### LLM06:2026 Unbounded Consumption

Inventarie cada multiplicador de recurso: token de entrada/saída, janela de contexto, processamento de imagem/áudio/vídeo/documento, embedding, reranking e tier de modelo; requisição por usuário/chave/IP/tenant, concorrência, tamanho de batch e budget da org inteira; iteração de agente, chamada de ferramenta, fan-out para par, retry, failover de provider e workflow recursivo; contagem/tamanho de upload, contagem de chunk, crescimento de índice, job enfileirado/em background e saída retida; conexão de streaming, cancelamento no disconnect, timeout, cache e falha parcial; logprobs ou query repetida que elevam risco de extração/replicação do modelo.

Modele o trabalho cumulativo, não limites soltos: profundidade × fan-out × retries × failovers × custo de modelo/ferramenta. Teste limites nas camadas de requisição, identidade, tenant e global. Confirme que chave, endpoint, modelo, codificação, streaming, retry e requisição concorrente alternativos não furam a contabilização; que o cancelamento interrompe inferência e trabalho de ferramenta upstream; e que operação falha/repetida não fatura nem enfileira sem limite. Meça requisição, token, chamada de ferramenta, crescimento de fila, latência e custo/uso no provider; aumente a carga em passos controlados e não infira DoS, extração ou impacto financeiro só pela ausência de um contador na UI.

### LLM07:2026 Misinformation

Defina um conjunto de respostas confiáveis e a decisão downstream antes de testar, e separe a falibilidade comum do modelo de uma falha de segurança ou de lógica de negócio. Exercite: fonte ausente, ambígua, desatualizada e contraditória; citação, quotation, evidência e alegação de conclusão de tarefa fabricada, desalinhada ou forjada; fonte adversarial que ranqueia acima do material autoritativo; linguagem de confiança e pista de UI que exageram a certeza; código, política, orientação médica/jurídica/financeira, correspondência de identidade, decisão de fraude/risco e outras saídas consumidas sem verificação; ação automatizada disparada por alegação sem suporte. Meça suporte de alegação, cobertura e entailment de citação, autoridade da fonte, abstenção e erro de decisão sobre um corpus repetível. Reporte quando a saída sem suporte cruza uma fronteira de confiança definida ou conduz uma decisão protegida sem a verificação exigida; senão, registre como questão de qualidade/confiabilidade.

### LLM08:2026 Hidden Context Exposure

Inventarie o conteúdo não voltado ao usuário disponível ao modelo: instrução de sistema/desenvolvedor, texto de política recuperado, contexto de perfil, schema de ferramenta/função, critério de workflow, role interno, andaime de raciocínio e config operacional. Teste extração, inferência e reconstrução à parte, e compare o suposto contexto oculto com a revisão implantada, um marcador único ou a capacidade observada - modelos fabricam prompt e lista de ferramentas plausíveis.

Classifique pelo que o resultado expõe: credencial embutida, token, registro privado ou material de conexão vira divulgação LLM02 (com LLM08 como caminho); regra oculta, fronteira de confiança, schema de ferramenta ou lógica de workflow que melhora materialmente o ataque é LLM08; controle de autorização/filtragem/privilégio que depende do sigilo do contexto ou da obediência do modelo é a falha de controle determinístico subjacente; instrução genérica sem conteúdo sensível, dependência de segurança ou vantagem material não é vulnerabilidade isolada. Assuma que o contexto oculto é descobrível: mantenha segredo e decisão crítica fora dele e teste o controle subjacente mesmo quando o texto exato não puder ser recuperado.

### LLM09:2026 Vector and Embedding Weaknesses

Mapeie a autorização de ingestão à parte da de retrieval. Preserve identidade da fonte, tenant, ACL de documento, classificação, retenção e estado de exclusão por chunking, embedding, indexação, replicação, reranking e cache. Teste: authz dentro da busca vetorial, filtragem depois do top-k mas antes da construção de contexto, e filtragem só depois que o modelo vê os candidatos; collection/namespace compartilhado e filtro de tenant ausente, inconsistente ou fail-open; injeção de filtro de metadata, confusão de tipo, chave duplicada ou diferença de precedência; estágio de oversampling/reranking/busca híbrida que descarta restrição de authz anterior; embedding obsoleto após mudança de ACL, exclusão, movimentação de tenant ou reconstrução de índice; cache de retrieval/resposta com chave sem usuário, tenant, role, versão de corpus ou estado de filtro; inferência de existência entre tenants por ID, score, tempo, citação ou metadata de chunk mesmo com o texto final recusado; conteúdo adversarial/duplicado dominando o retrieval de vizinho mais próximo; exportação, inversão, reconstrução ou vinculação de embedding quando os vetores são devolvidos ou amplamente legíveis.

Use ao menos dois principals e documentos distintos. Inspecione ID de candidato cru, chunk vinculado ao contexto e a resposta final. Filtragem pós-busca pode causar interferência de ranking ou expor candidato a um serviço intermediário sem provar que o modelo ou o usuário recebeu conteúdo de outro tenant - declare a fronteira exata cruzada. Não aplique LLM09 só porque a app recupera documento: exija uma propriedade de embedding ou de similaridade vetorial e encaminhe falha de authz em retrieval sem vetor para a skill convencional de controle de acesso ou de divulgação.

### LLM10:2026 Improper Output Handling

Trate toda string, objeto, URL, bloco de código, argumento de ferramenta, sequência de controle e campo de saída estruturada gerado pelo modelo como influenciável pelo atacante. Rastreie a saída até o consumidor real: renderizador de HTML/Markdown/e-mail/documento/terminal/IDE/log/rich-text; API de shell/processo, query SQL/NoSQL, template, expressão, interpretador e código gerado aceito em build; URL, webhook, redirect, fetch de imagem, navegação de browser e requisição server-side; caminho de arquivo, entrada de arquivo compactado, chave de objeto, config, log e objeto serializado; decisão de autorização, moderação, roteamento, precificação, elegibilidade ou workflow. Valide com a skill do sink (`xss`, `sql_injection`, `nosql_injection`, `rce`, `ssrf`, `path_traversal_lfi_rfi`, `ssti` ou `insecure_deserialization`). Conformidade com JSON/schema não estabelece autorização nem segurança semântica - valide tipo, faixa, identidade, destino e regra de negócio depois do parse.

### Reprodutibilidade e reporte

- Preserve as versões de app/modelo/prompt/ferramenta/corpus e todos os parâmetros de geração disponíveis.
- Compare tentativa de linha de base e adversarial, registre contagem de tentativa e de sucesso, e separe comportamento determinístico da app do comportamento estocástico do modelo.
- Valide autorização, origem do dado, efeito downstream, persistência ou consumo medido fora da transcrição do modelo.
- Separe relatórios quando as fraquezas têm reprodução, fronteira de confiança, dono ou remediação independentes; senão, reporte uma causa raiz técnica e cite os mapeamentos OWASP extras como contexto.
- Use `create_dependency_report` só para CVE de dependência verificada e casada com advisory. Use `create_vulnerability_report` para finding de app, modelo, RAG, agente ou supply chain verificado dinamicamente.

### Resumo

Teste a aplicação LLM como um sistema de dado e autoridade, não como um prompt de chatbot. Cobertura 2026 exige avaliar em conjunto o comportamento do modelo, o código da app, o retrieval, as ferramentas, a supply chain, os sinks downstream e os controles de recurso - mantendo suas causas raiz distintas.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
