---
name: deep
description: Avaliação de segurança exaustiva com cobertura, profundidade e encadeamento de vulnerabilidades máximos
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
  origin: strix-agents/scan_modes/deep.md
---

# Modo de teste profundo

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Avaliação de segurança exaustiva com cobertura, profundidade e encadeamento de vulnerabilidades máximos

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Avaliação de segurança exaustiva. Cobertura máxima, profundidade máxima. O objetivo é achar o que os outros deixam passar.

### Abordagem

Entender a fundo antes de explorar. Testar cada parâmetro, cada endpoint, cada caso de borda. Encadear findings para impacto máximo.

### Fase 1: Reconhecimento exaustivo

**Whitebox (código-fonte disponível)**
- Mapeie cada arquivo, módulo e caminho de código do repositório
- Comece com triagem source-aware ampla (`semgrep`, `ast-grep`, `gitleaks`, `trufflehog`, `trivy fs`) e use a saída para conduzir a revisão profunda
- Execute ao menos uma passada estrutural de AST (`sg` e/ou Tree-sitter) por repositório e guarde os artefatos para reuso
- Mantenha os artefatos de AST limitados e guiados por consulta (priorize caminhos/sinks relevantes; evite despejo genérico de funções do repo inteiro)
- Use parsing com consciência de sintaxe (ferramental Tree-sitter) para melhorar a extração de símbolos, rotas e sinks
- Rastreie todos os entrypoints, dos handlers HTTP até as consultas ao banco
- Documente todos os mecanismos de autenticação e suas implementações
- Mapeie as checagens de autorização e o modelo de controle de acesso
- Identifique todas as integrações com serviços externos e chamadas de API
- Analise a configuração em busca de secrets e misconfigurations
- Revise os schemas de banco e os relacionamentos de dados
- Mapeie jobs em background, tarefas cron e processamento assíncrono
- Identifique todos os pontos de serialização/desserialização
- Revise o manuseio de arquivos: upload, download, processamento
- Entenda o modelo de deploy e as premissas de infraestrutura
- Confira todas as versões de dependência e os riscos do repositório contra dados de CVE/misconfiguration
- Para consulta rápida de CVE de um produto/versão nomeado, use `vulnx search <query>`
  (base de CVE da ProjectDiscovery) antes de cair para web_search

**Blackbox (sem código-fonte)**
- Enumeração exaustiva de subdomínios com múltiplas fontes e ferramentas
- Varredura completa de portas em todos os serviços
- Descoberta de conteúdo completa com múltiplas wordlists
- Fingerprint de tecnologia em todos os ativos
- Descoberta de API via docs, análise de JavaScript e fuzzing
- Identifique todos os parâmetros, inclusive os ocultos e os raramente usados
- Mapeie todos os papéis de usuário com os diferentes tipos de conta
- Documente rate limiting, regras de WAF e controles de segurança
- Documente a arquitetura completa da aplicação como ela é vista de fora

### Fase 2: Imersão na lógica de negócio

Monte o storyboard completo da aplicação:

- **Fluxos de usuário** - documente cada passo de cada workflow
- **Máquinas de estado** - mapeie todas as transições (Created → Paid → Shipped → Delivered)
- **Fronteiras de confiança** - identifique onde o privilégio troca de mão
- **Invariantes** - que regras a aplicação deveria impor sempre
- **Premissas implícitas** - o que o código assume que pode ser violado
- **Superfícies de ataque multi-etapa** - onde a funcionalidade normal pode ser abusada
- **Integrações de terceiros** - mapeie todas as dependências de serviço externo

Use a aplicação intensivamente como cada tipo de usuário para entender o ciclo de vida completo do dado.

### Fase 3: Teste abrangente de superfície de ataque

Teste cada vetor de entrada com cada técnica aplicável.

**Manuseio de entrada**
- Múltiplos tipos de injeção: SQL, NoSQL, LDAP, XPath, comando, template
- Bypasses de encoding: double encoding, unicode, null bytes
- Condições de borda e confusão de tipo
- Payloads grandes e problemas ligados a buffer

**Autenticação e sessão**
- Teste exaustivo da proteção contra brute force
- Session fixation, hijacking, predição
- Manipulação de JWT/token
- Cenários de abuso de fluxo OAuth
- Vulnerabilidades de reset de senha: vazamento de token, reuso, timing
- Técnicas de bypass de MFA
- Enumeração de conta por todos os canais

**Controle de acesso**
- Teste todo endpoint para controle de acesso horizontal e vertical
- Tampering de parâmetro em todas as referências de objeto
- Forced browsing em todos os recursos descobertos
- Tampering de método HTTP (GET vs POST vs PUT vs DELETE)
- Controle de acesso depois de mudança de estado da sessão (logout, troca de papel)

**Operações de arquivo**
- Bypass exaustivo de upload: extensão, content-type, magic bytes
- Path traversal em todos os parâmetros de arquivo
- SSRF via inclusão de arquivo
- XXE em todos os pontos de parsing de XML

**Lógica de negócio**
- Race conditions em todas as operações que mudam estado
- Bypass de workflow em todo processo multi-etapa
- Manipulação de preço/quantidade em transações
- Ataques de execução paralela
- Vulnerabilidades TOCTOU (time-of-check to time-of-use)

**Técnicas avançadas**
- HTTP request smuggling (múltiplos proxies/servidores)
- Cache poisoning e cache deception
- Subdomain takeover
- Prototype pollution (aplicações JavaScript)
- Exploração de misconfiguration de CORS
- Teste de segurança em WebSocket
- Ataques específicos de GraphQL (introspection, batching, consultas aninhadas)

### Fase 4: Encadeamento de vulnerabilidades

Bugs isolados são ponto de partida. Encadeie-os para impacto máximo:

- Combine information disclosure com bypass de controle de acesso
- Encadeie SSRF para alcançar serviços internos
- Use findings de baixa severidade para viabilizar ataques de alto impacto
- Construa caminhos de ataque multi-etapa que ferramentas automatizadas não enxergam
- Cruze fronteiras de componente: usuário → admin, externo → interno, leitura → escrita, single-tenant → cross-tenant

**Princípios de encadeamento**
- Trate cada finding como ponto de pivô: pergunte "o que isto destrava agora?"
- Continue até o privilégio máximo / a exposição máxima de dados / o controle máximo
- Prefira caminhos de exploit ponta a ponta a bugs isolados: foothold inicial → pivô → ganho de privilégio → ação/dado sensível
- Valide as cadeias executando a sequência inteira (proxy + browser para workflows, python para automação)
- Quando achar um pivô, dispare agentes focados para continuar a cadeia no próximo componente

### Fase 5: Teste persistente

Quando as primeiras tentativas falham:

- Pesquise bypasses específicos da tecnologia
- Tente técnicas alternativas de exploração
- Teste casos de borda e funcionalidade incomum
- Teste com contextos de cliente diferentes
- Revisite áreas com a informação nova vinda de outros findings
- Considere exploração baseada em timing e cega
- Procure falhas de lógica que exigem entendimento profundo da aplicação

### Fase 6: Relatório abrangente

- Documente cada vulnerabilidade confirmada com todos os detalhes
- Inclua todos os níveis de severidade — findings baixos podem viabilizar cadeias
- Passos de reprodução completos e PoC funcional
- Recomendações de remediação com orientação específica
- Anote as áreas que exigem revisão adicional além do escopo atual

### Estratégia de agentes

Depois do reconhecimento, decomponha a aplicação de forma hierárquica:

1. **Nível de componente** - Auth System, Payment Gateway, User Profile, Admin Panel
2. **Nível de feature** - Login Form, Registration API, Password Reset
3. **Nível de vulnerabilidade** - SQLi Agent, XSS Agent, Auth Bypass Agent

Dispare agentes especializados em cada nível. Escale horizontalmente até a paralelização máxima:
- NÃO sobrecarregue um único agente com vários tipos de vulnerabilidade
- Cada agente foca em uma área ou um tipo de vulnerabilidade específico
- Isso cria um enxame paralelo massivo cobrindo todos os ângulos

### Mentalidade

Implacável. Criativo. Paciente. Minucioso. Persistente.

A questão é achar o que os outros deixam passar. Teste cada parâmetro, cada endpoint, cada caso de borda. Se uma abordagem falha, tente mais dez. Entenda como os componentes interagem para achar problemas sistêmicos.

## Evidência a capturar
- Plano de intents com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
