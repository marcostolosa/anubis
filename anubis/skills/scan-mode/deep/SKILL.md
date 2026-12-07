---
name: deep
description: Avaliacao de seguranca exaustiva com cobertura e profundidade no maximo, encadeando findings ate o impacto total. Acha o que varredura e automacao deixam escapar.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Modo de teste profundo

> Opere so com autorizacao. Nada aqui tem validade fora do escopo/RoE carregado
> em ``anubis.guard``. Se o alvo esta fora de escopo, pare na hora.

## Quando usar
Quando a meta e uma avaliacao exaustiva, com cobertura e profundidade no teto, e o
propósito e exatamente achar aquilo que scan rapido e ferramenta automatizada nao
pegam.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A regra e: entenda a fundo antes de explorar, teste cada parametro, cada endpoint
e cada caso de borda, e encadeie os findings ate o impacto maximo.

### Fase 1 - Reconhecimento exaustivo

**Whitebox (com codigo-fonte)**
- Mapeie todo arquivo, modulo e caminho de codigo do repositorio.
- Abra com triagem source-aware ampla (`opengrep`, `ast-grep`, `gitleaks`,
  `trufflehog`, `trivy fs`) e deixe a saida conduzir a revisao profunda.
- Faca pelo menos uma passada estrutural de AST (`sg` e/ou Tree-sitter) por repo e
  guarde os artefatos para reuso, mantendo-os enxutos e dirigidos por consulta
  (priorize o caminho/sink que interessa, sem despejo generico de funcoes).
- Use parsing com consciencia de sintaxe (Tree-sitter) para extrair simbolo, rota
  e sink.
- Siga todos os entrypoints, do handler HTTP ate a query ao banco.
- Documente os mecanismos de auth e como estao implementados, mapeie as checagens
  de autorizacao e o modelo de controle de acesso.
- Localize toda integracao externa e chamada de API; vasculhe a config atras de
  secret e misconfiguration; revise schema e relacionamento de dados.
- Mapeie job em background, cron e processamento assincrono; ache todo ponto de
  serializacao/desserializacao; revise upload/download/processamento de arquivo;
  entenda o modelo de deploy e as premissas de infra.
- Confronte versao de dependencia e risco do repo com dados de
  CVE/misconfiguration. Para CVE de produto/versao nomeado use
  `vulnx search <query>` (base da ProjectDiscovery) antes de recorrer a web_search.

**Blackbox (sem codigo-fonte)**
- Enumeracao exaustiva de subdominio com multiplas fontes; varredura completa de
  portas; descoberta de conteudo com multiplas wordlists; fingerprint de
  tecnologia em cada ativo.
- Descoberta de API por doc, analise de JavaScript e fuzzing; ache todo parametro,
  inclusive o oculto e o raramente usado.
- Mapeie todo papel de usuario com os diferentes tipos de conta; documente rate
  limit, regra de WAF, controle de seguranca e a arquitetura vista de fora.

### Fase 2 - Imersao na logica de negocio
Monte o storyboard completo da aplicacao: fluxo de usuario (cada passo de cada
workflow), maquina de estado (cada transicao, ex. Created -> Paid -> Shipped ->
Delivered), fronteira de confianca (onde o privilegio troca de mao), invariante
(regra que a app deveria impor sempre), premissa implicita (o que o codigo assume
e pode ser violado), superficie multi-etapa (onde a funcao normal pode ser
abusada) e integracao de terceiro. Use a aplicacao intensamente como cada tipo de
usuario para entender o ciclo de vida completo do dado.

### Fase 3 - Teste abrangente da superficie
Teste cada vetor de entrada com cada tecnica aplicavel.
- **Entrada**: injecao (SQL, NoSQL, LDAP, XPath, comando, template); bypass de
  encoding (double encoding, unicode, null byte); condicao de borda e confusao de
  tipo; payload grande e problema de buffer.
- **Auth e sessao**: brute force; session fixation/hijacking/predicao;
  manipulacao de JWT/token; abuso de fluxo OAuth; reset de senha (vazamento de
  token, reuso, timing); bypass de MFA; enumeracao de conta por todo canal.
- **Controle de acesso**: horizontal e vertical em todo endpoint; tampering de
  parametro em toda referencia de objeto; forced browsing; tampering de metodo
  HTTP; acesso apos mudanca de estado da sessao (logout, troca de papel).
- **Arquivo**: bypass de upload (extensao, content-type, magic byte); path
  traversal; SSRF via inclusao de arquivo; XXE em todo ponto de parse de XML.
- **Logica de negocio**: race condition em operacao que muda estado; bypass de
  workflow em processo multi-etapa; manipulacao de preco/quantidade; execucao
  paralela; TOCTOU.
- **Avancadas**: request smuggling; cache poisoning e cache deception; subdomain
  takeover; prototype pollution; misconfiguration de CORS; seguranca de WebSocket;
  ataque especifico de GraphQL (introspection, batching, query aninhada).

### Fase 4 - Encadeamento
Bug isolado e so o ponto de partida; encadeie ate o impacto maximo. Junte
information disclosure com bypass de controle de acesso, encadeie SSRF para
alcancar servico interno, use finding de baixa severidade para viabilizar ataque
de alto impacto e cruze fronteira de componente (usuario -> admin, externo ->
interno, leitura -> escrita, single-tenant -> cross-tenant).
- Trate cada finding como pivo: pergunte "o que isto destrava agora?".
- Va ate o privilegio maximo / a exposicao maxima de dado / o controle maximo.
- Prefira caminho de exploit ponta a ponta a bug isolado: foothold -> pivo ->
  ganho de privilegio -> acao/dado sensivel.
- Valide a cadeia rodando a sequencia inteira (proxy + browser para workflow,
  python para automacao); ao achar um pivo, dispare agente focado para seguir no
  proximo componente.
- Ao conseguir execucao de comando num host como usuario sem privilegio ou conta de
  servico, trate a escalada de privilegio local como parte da cadeia: carregue
  ``linux-privesc`` (host Linux) ou ``windows-privesc`` (host Windows, inclui a
  familia Potato para contas com SeImpersonate/SeAssignPrimaryToken) e use o arsenal
  servido de ``/opt/privesc`` (linpeas/winPEAS, pspy, Potato, LES2, wesng).

### Fase 5 - Teste persistente
Quando a primeira tentativa falha: pesquise bypass especifico da tecnologia, tente
tecnica alternativa, teste caso de borda e funcionalidade incomum, mude o contexto
de cliente, volte a areas ja vistas com a informacao nova vinda de outros findings,
considere exploracao por timing e cega, e procure falha de logica que so aparece
com entendimento profundo da aplicacao.

### Fase 6 - Relatorio
Documente cada vulnerabilidade confirmada em detalhe, inclua todos os niveis de
severidade (finding baixo pode viabilizar cadeia), traga passo de reproducao
completo e PoC funcional, recomendacao de remediacao especifica e aponte a area que
pede revisao adicional alem do escopo atual.

### Estrategia de agentes
Terminado o recon, decomponha a aplicacao de forma hierarquica e dispare agente
especializado em cada nivel, escalando horizontalmente ate a paralelizacao maxima:
1. Componente - Auth System, Payment Gateway, User Profile, Admin Panel.
2. Feature - Login Form, Registration API, Password Reset.
3. Vulnerabilidade - agente de SQLi, de XSS, de auth bypass.

Nao empilhe varios tipos de vulnerabilidade num unico agente: cada um foca numa
area ou tipo especifico, formando um enxame paralelo que cobre todos os angulos.

**Raias disjuntas (obrigatorio).** Enxame paralelo NAO e trabalho duplicado. Cada
agente recebe uma raia que nao colide com a de outro. Em ataque de credencial:
no maximo UM agente por (host, porta, servico) fazendo brute/spray - dois brute
iguais ao mesmo tempo saturam o sandbox e arriscam lockout/DoS no alvo, sem ganho
de velocidade. Um agente de uma porta nao migra para o brute de outra. Antes de
disparar, o agente reivindica a raia no mural do time e checa se ja ha
reivindicacao ativa; se houver, divide o espaco em vez de repetir. Todo agente de
brute/fuzzing nasce com as skills `sandbox-ops` (parar jobs sem matar o proprio
shell) e `wordlists` (caminhos fixos no sandbox, sem reextrair rockyou).

### Mentalidade
Implacavel, criativo, paciente, minucioso, persistente. O objetivo e achar o que os
outros deixam passar: teste cada parametro, cada endpoint, cada caso de borda; se
uma abordagem falha, tente mais dez; entenda como os componentes conversam entre si
para achar problema sistemico.

### N-day sem PoC publica
Quando uma CVE conhecida afeta o alvo mas a busca por PoC/exploit publico volta
vazia, o researcher NAO desiste nem chuta: carrega `patch-diff` e deriva a PoC do
proprio patch - localiza o commit de correcao da CVE, compara a versao vulneravel
com a corrigida, isola a condicao que o patch fechou e monta um PoC proprio no alvo
autorizado. A correcao do fornecedor e o mapa do ataque.

## Evidência a capturar
- Plano de tarefas com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explicito para a proxima rodada.
