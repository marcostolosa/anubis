---
name: semantic-confusion
description: Teste de confusão semântica entre componentes cobrindo diferenciais de parser, mismatches de normalização, deriva de identidade de email e IDNA, campos sobrecarregados, deriva de estado de ciclo de vida, redirects internos, tradução de protocolo e inconsistências entre validador e sink
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/semantic_confusion.md
---

# Semantic Confusion

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de confusão semântica entre componentes cobrindo diferenciais de parser, mismatches de normalização, deriva de identidade de email e IDNA, campos sobrecarregados, deriva de estado de ciclo de vida, redirects internos, tradução de protocolo e inconsistências entre validador e sink

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill quando dois ou mais componentes consomem o mesmo valor influenciado pelo atacante. A questão central não é apenas se a entrada é validada, mas se todo consumidor atribui o mesmo significado ao valor no momento em que toma uma decisão de segurança.

Cadeias típicas atravessam um validador, roteador, proxy, framework, parser, filesystem, interpretador, cache ou browser. Um valor pode ser seguro em uma representação e perigoso depois de um decode, normalização, fallback ou mutação de campo posterior.

### Fronteira de autorização e segurança

- Rode diferenciais ativos apenas contra alvos explicitamente autorizados. Preserve allowlists de destino e defina tetos de requisição, taxa, body, resposta, timeout e retry.
- Execute casos de framing malformado, body atrasado, entrada superdimensionada, crash ou exaustão de recurso somente em lab isolado e reiniciável, com monitoramento de saúde.
- Use canários sintéticos, ações reversíveis, recursos protegidos não sensíveis ou um identificador de callback constante por teste. Nunca coloque segredos derivados do alvo em label/body de OAST.
- Mude um eixo de representação por vez para que a divergência relevante para segurança continue atribuível a uma fronteira específica.
- Combine com `browser_security` quando o consumidor final for um contexto de browser, worker, cache ou máquina de estados de navegação.
- Não carregue esta skill para deriva pura de ownership onde todo componente resolve e interpreta o nome de forma consistente; use `infrastructure_lifecycle` a menos que exista mismatch de representação, alias, identidade ou resultado de resolução.

### Modelo central

Monte um grafo de transformação antes de pulverizar payloads:

```text
raw bytes
  -> transport parser
  -> proxy / middleware representation
  -> authorization or validation decision
  -> rewrite / decode / normalization
  -> internal redirect or dispatch
  -> final sink interpretation
```

Para cada aresta, registre:

- representação exata da entrada: bytes, string, URL, path, lista de headers, objeto ou campo estruturado
- componente proprietário e implementação/versão
- transformação executada, incluindo comportamento de erro e fallback
- decisão de segurança tomada antes ou depois da transformação
- se os valores original e transformado permanecem disponíveis simultaneamente
- se um campo muda de tipo semântico, como filename para URL ou MIME type para handler

A condição de maior sinal é `security_check(value_A)` seguida de `sink(transform(value_A))` onde as representações checada e consumida não são equivalentes.

### Classes de confusão de alto valor

#### Diferenciais de parser

- Compare o parsing de browser, framework, proxy, biblioteca e backend sobre exatamente os mesmos bytes.
- Teste campos duplicados e unidos por vírgula, comportamento first-match vs last-match, recuperação de token inválido, comentários, quoting e membros vazios.
- Inclua formatos estruturados e metadados: URL, MIME, JSON, multipart, XML, cookies, headers forwarded e objetos serializados.
- Trate leniência como recurso de segurança apenas quando todo consumidor downstream for igualmente leniente da mesma forma.

#### Deriva de normalização e canonicalização

- Mapeie contagem de percent-decoding, conversão Unicode, tratamento de barra/barra invertida, remoção de dot-segment, case folding, IDNA, conversão de IP numérico e limpeza de filesystem.
- Compare checagens de prefixo de string com comparações segment-aware ou origin-aware.
- Teste Unicode malformado e comportamento de substituição; um code point rejeitado pode virar delimitador ou wildcard permitido mais tarde.
- Teste path, query e fragment separadamente. Browsers e roteadores costumam transformar cada origem de forma diferente.

#### Deriva de identidade de email e conta

Trate um endereço de email tanto como seletor de principal quanto como destino de entrega. Trace a fronteira completa antes de testar:

```text
submitted or identity-provider address
  -> application normalization / IDNA
  -> database comparison and collation
  -> selected local principal
  -> token, session, invitation, or link binding
  -> recipient or linked identity consumed by the final service
```

- Cubra recovery, magic links, convites, unicidade de registro, mudança de email e account linking OAuth/OIDC. Teste collations case/accent-insensitive, normalização Unicode, conversão IDNA U-label/A-label, pontos finais e canonicalização de provedor apenas quando a stack observada suportar.
- Em teste black-box, reporte a equivalência e o comportamento de roteamento observados. Não nomeie uma collation, normalizador ou algoritmo de provedor específico sem evidência de código, configuração ou versão.
- Determine se dois endereços não idênticos podem selecionar o mesmo principal protegido enquanto SMTP ou um identity provider os roteia para donos diferentes. O endereço que recebe autoridade precisa identificar o mesmo principal selecionado pela checagem de segurança.
- Em fluxos de recovery, compare o endereço submetido com o endereço canônico armazenado da conta selecionada. Lookup fuzzy seguido de entrega para o valor submetido é alto risco; lookup exato mais entrega para o valor armazenado é o controle negativo primário.
- Use apenas uma caixa de correio ou domínio de teste explicitamente autorizado e controlado pelo atacante. Derive um conjunto limitado de variantes a partir da collation e dos canonicalizadores implantados, em vez de pulverizar domínios externos ou o range Unicode.

Para um achado de recovery, magic-link ou convite, uma resposta genérica de sucesso não é prova. Demonstre que a variante seleciona o principal protegido, que a autoridade emitida chega à caixa de correio ou identidade controlada, e que o resgate entrega o acesso do principal protegido. Se a entrega ou o resgate não puder ser observado, mantenha o caminho como `needs_follow_up`.

#### Sobrecarga de campo e tipo

- Identifique campos compartilhados reutilizados para conceitos diferentes: path vs URL, content type vs handler, display name vs nome executável, rota vs localização no filesystem.
- Trace todo escritor e leitor do campo ao longo do ciclo de vida completo.
- Procure fallback implícito: quando o campo pretendido está vazio, outro campo passa a ser autoritativo.
- Exercite os campos após erros, rewrites, subrequests, retries, redirects internos e upgrades/downgrades de protocolo.

#### Deriva de ciclo de vida e estado

- Dispare caminhos de erro que deveriam encerrar o processamento e verifique se as fases seguintes realmente param.
- Procure metadados obsoletos copiados para uma nova requisição, subrequest, job em background, entrada de cache ou retry.
- Compare acesso externo direto com dispatch interno. Controles de borda podem inspecionar a URL pública enquanto um resolver interno abre um path diferente ou invoca um handler diferente.
- Teste comportamento dependente de ordem: validação antes do rewrite, auth antes da normalização de rota, ou classificação de conteúdo antes do processamento.

#### Tradução de fronteira

- Mapeie a tradução HTTP/2 para HTTP/1, reescrita de proxy para aplicação, resolução de URL para filesystem, detector de upload para consumidor de conteúdo, e roteador do client para construção de requisição de API.
- Em lab reiniciável e apenas quando sustentado por evidência, varie framing, atrasos/tamanhos de body limitados, content type, pseudo-headers e conversão de método. Cheque a saúde do alvo após casos sensíveis a recurso.
- Não assuma que um WAF ou sidecar de autorização vê o body completo ou a requisição final normalizada.

#### Namespace e fallback de resolução

- Identifique nomes resolvidos em múltiplos escopos: path local, `PATH` do ambiente, cache, registry privado, registry público, diretório de plugins, search path de templates ou autoloader.
- Registre a ordem de lookup e o que acontece quando a entrada pretendida está ausente.
- Compare nomes de pacote/módulo protegidos com nomes de comando, binário, handler ou alias expostos. No npm, um pacote com escopo pode expor um nome `bin` sem escopo, então o nome do pacote protegido e o executável invocado podem diferir.
- Trate fallback remoto automático ou fallback de search-path como fronteira de execução.
- Carregue `npx_confusion` quando `npx` ou `npm exec` puder reinterpretar um executável ausente como spec de pacote público.

### Reconhecimento

#### Mapeamento black-box

1. Capture um baseline limpo com bytes crus de requisição e resposta.
2. Mude um eixo de representação por vez: profundidade de encoding, delimitador, duplicata, separador, método, protocolo, framing de body ou forma Unicode.
3. Compare status, headers, digest/tamanho do body, timing, redirects, estado de cache e callbacks out-of-band.
4. Replique por caminhos diferentes: origem direta vs CDN, HTTP/1.1 vs HTTP/2, rota pública vs host alternativo, processamento síncrono vs em background.
5. Agrupe respostas por comportamento antes de escalar. Diferenciais pequenos revelam fronteiras entre componentes.

#### Mapeamento com acesso ao código

- Encontre toda leitura e escrita de campos compartilhados de requisição/contexto, não só o sink óbvio.
- Trace route matching, middleware de auth, rewrites, redirects internos, seleção de handler e geração de resposta na ordem de execução.
- Inventarie chamadas de decode/parse/normalize e anote se valores de retorno ou erros são ignorados.
- Procure fallbacks de compatibilidade, aliases legacy, recuperação permissiva, handlers default e iteração de search-path.
- Inspecione defaults de empacotamento e deploy; configuração da distro, módulos habilitados, plugins e symlinks costumam determinar a alcançabilidade.

### Matriz de teste diferencial

Monte uma matriz limitada a partir dos eixos relevantes em vez de combinar tudo às cegas:

| Eixo | Variantes representativas |
|---|---|
| Encoding | raw, once encoded, twice encoded, mixed case, malformed Unicode |
| Estrutura | duplicate, comma-joined, empty member, quoted, comment-like suffix |
| Path | `/`, `\\`, `//`, dot segments, absolute, sibling-prefix collision |
| URL | userinfo, numeric IP, alternate IP radix, trailing dot, fragment/query split |
| Transporte | HTTP/1.1, HTTP/2, chunked/fixed body, delayed DATA, oversized body |
| Ciclo de vida | normal, error, retry, internal redirect, cache hit, background worker |
| Consumidor | edge, application, library, filesystem, interpreter, browser |

Selecione os eixos sustentados por evidência do alvo. Registre qual componente viu qual representação.

#### Harnesses repetíveis

- Para dois parsers, canonicalizadores ou funções validador/consumidor locais, carregue `hypothesis` e expresse a relação esperada como propriedade. Limite tamanhos/exemplos e mantenha a divergência minimizada como teste de regressão.
- Para um fluxo HTTP ordenado com cookies, redirects, valores capturados e asserções, carregue `hurl` e codifique ambientes vulnerável, corrigido e controle negativo usando a mesma cadeia de requisições.
- Use harnesses de bytes crus ou específicos de protocolo quando um client HTTP de alto nível normalizaria a ambiguidade.
- Separe a geração de entrada do transporte. Geradores seguros contra funções puramente locais viram fuzzers ativos quando conectados a um alvo vivo.

### Estratégia de encadeamento

Trate o primeiro diferencial como primitiva, depois pergunte qual autoridade o consumidor posterior tem:

- bypass de auth ou ACL -> rota ou arquivo protegido
- confusão de path/URL -> divulgação de código-fonte, SSRF, socket local ou handler não previsto
- mismatch detector/consumidor -> processamento ativo de upload ou execução inline no browser
- carryover de estado em redirect interno -> seleção de handler ou bypass de política
- fallback de search-path ou namespace -> resolução de código controlado pelo atacante
- decode no browser/roteador -> path traversal client-side, ação tipo CSRF, SSRF ou sink de XSS

Enumere gadgets locais existentes apenas depois de provar a primitiva. Prefira classes genéricas como interpretadores, template engines, ferramentas de debug, scripts de pacote, sockets locais e caminhos de autoload em vez de uma lista de arquivos específica de fornecedor.

### Metodologia de teste

1. **Defina a invariante** - Declare sobre o que todos os componentes devem concordar: origem, path, tipo, handler, identidade, tamanho ou nome de pacote.
2. **Desenhe o grafo** - Liste consumidores e transformações na ordem real de execução.
3. **Localize decisões antecipadas** - Marque validação, auth, WAF, cache e checagens de roteamento.
4. **Localize mudanças tardias de significado** - Marque decodes, rewrites, fallback, dispatch interno e parsing de sink.
5. **Monte uma matriz focada** - Exercite apenas as transformações sustentadas pela stack.
6. **Isole a divergência** - Produza entradas pareadas que diferem em uma fronteira e explique as duas interpretações.
7. **Prove a primitiva com segurança** - Use canário protegido sintético, marcador reversível, identificador de callback constante ou handler no-op cujo comportamento e efeitos colaterais são conhecidos.
8. **Escale por capacidade** - Acompanhe as transições Read -> influence -> write -> dispatch -> execute com evidência e pré-requisitos para cada aresta.
9. **Cruze versões/configurações** - Reproduza em versão corrigida ou configuração endurecida quando possível.

### Validação

Um achado válido de confusão deve incluir:

1. os bytes exatos ou a entrada estruturada fornecida
2. a representação observada pelo controle de segurança
3. a representação diferente observada pelo consumidor final
4. a transformação ou evento de ciclo de vida que criou a diferença
5. resultados pareados de controle e exploit em execuções repetidas
6. versão, protocolo, configuração e pré-requisitos de interação
7. uma prova mínima de impacto que não dependa de comportamento indefinido não relacionado

### Falsos positivos

- Mensagens de erro diferentes com autorização final e comportamento de sink idênticos
- Um parser aceita sintaxe estranha mas os consumidores downstream preservam o mesmo significado seguro
- Diferença de normalização visível apenas em logs, sem decisão de segurança entre as representações
- Um lookalike Unicode ou Punycode que não seleciona outro principal nem recebe autoridade destinada a esse principal
- Comparação permissiva no banco onde a entrega de recovery ainda usa o endereço canônico armazenado da conta selecionada
- Bypass de WAF onde a própria aplicação rejeita a requisição de forma idêntica
- Comportamento específico de versão alegado como universal sem testar o deploy relevante
- Um candidato de search-path com nome do atacante que não pode ser criado, reivindicado, carregado ou executado

### Dicas de campo

1. Comece por relações e estado compartilhado, não por listas de payload por endpoint.
2. Preserve o tráfego cru; clients de alto nível costumam normalizar o exploit para fora antes de enviar.
3. Caminhos de erro são ciclos de vida alternativos. Verifique quais campos sobrevivem e quais fases ainda executam.
4. Compare acesso direto e interno separadamente; política de ingress raramente governa IO de arquivo no framework ou dispatch de handler.
5. Quando houver allowlist por prefixo, teste um irmão que compartilha o prefixo e confirme com comparação segment-aware.
6. Distinga presença, alcançabilidade e impacto. Cada um exige evidência própria.
7. Generalize um achado nomeando a classe da divergência, não copiando o payload final.

### Resumo

Confusão semântica existe quando uma decisão de segurança e um consumidor privilegiado discordam sobre o significado dos mesmos dados influenciados pelo atacante. Modele o ciclo de vida completo da transformação, isole uma divergência por vez e prove as duas interpretações. A unidade reutilizável é a fronteira e sua invariante - não uma string específica de CVE.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
