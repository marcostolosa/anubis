---
name: standard
description: Avaliação equilibrada e sistemática, cobrindo toda a superfície de ataque sem a profundidade exaustiva de um audit completo
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Modo de teste padrão

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando há tempo para cobrir a superfície de ataque por inteiro de forma metódica, mas não para esgotar cada caminho. É o meio-termo: entender a aplicação primeiro, depois testá-la área por área.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste estruturado por toda a superfície. Entenda a aplicação antes de atacá-la.

### Fase 1: reconhecimento

**Com código-fonte (whitebox)**
- Mapeie a estrutura: módulos, entrypoints, roteamento, e identifique o padrão de arquitetura (MVC, microsserviços, monólito).
- Rode `opengrep` como primeira passada para priorizar os fluxos de risco antes da revisão manual profunda.
- Faça ao menos uma passada de mapeamento estrutural de AST (`sg` e/ou Tree-sitter) e use a saída para posicionar rotas, sinks e fronteiras de confiança; mantenha-a presa a caminhos e hipóteses relevantes, sem despejo genérico de funções.
- Rastreie os vetores de entrada - formulários, APIs, uploads, headers, cookies - e revise os fluxos de autenticação e autorização.
- Analise as interações com o banco e o uso de ORM; entenda o modelo de dados e onde ficam os dados sensíveis.
- Cheque dependências e riscos do repositório com `trivy fs`, `gitleaks` e `trufflehog`.

**Sem código-fonte (blackbox)**
- Faça crawl minucioso, exercitando cada funcionalidade; enumere endpoints, parâmetros e features.
- Faça fingerprint da stack e mapeie papéis de usuário e níveis de acesso.
- Capture o tráfego no proxy para entender os padrões de request/response.

### Fase 2: lógica de negócio

Antes de buscar vulnerabilidades, entenda como a aplicação funciona:

- **Fluxos críticos** - pagamento, cadastro, acesso a dados, funções de admin.
- **Fronteiras de papel** - que ações cada tipo de usuário pode disparar.
- **Regras de acesso a dados** - o que deveria ficar isolado entre usuários.
- **Transições de estado** - ciclo de vida do pedido, mudanças de status da conta.
- **Fronteiras de confiança** - por onde flui privilégio ou dado sensível.

### Fase 3: teste sistemático

Cubra cada superfície com método; dispare subagentes focados por área.

**Validação de entrada** - injeção em todos os campos (SQL, XSS, comando, template), bypass de upload, manipulação de busca/filtro, tratamento de redirect e de parâmetros de URL.

**Autenticação e sessão** - proteção contra brute force, entropia e manuseio do token de sessão, fluxo de reset de senha, invalidação de sessão no logout, técnicas de bypass de auth.

**Controle de acesso** - horizontal (usuário A alcançando recursos do B), vertical (usuário comum chegando a funções de admin), consistência entre a authz da API e da UI, e manipulação de referência direta a objeto.

**Lógica de negócio** - bypass de processo multi-etapa (pular ou reordenar etapas), race conditions em operações que mudam estado, condições de borda (negativo, zero, extremos) e replay/manipulação de transação.

### Fase 4: exploração

- Todo finding exige PoC funcional e impacto real, não teórico.
- Encadeie vulnerabilidades para expor a severidade máxima e documente o caminho completo da entrada ao impacto.
- Para exploit mais elaborado, use scripts Python via `exec_command`.

### Fase 5: relatório

Documente cada vulnerabilidade confirmada com passos de reprodução, severidade baseada em explorabilidade e impacto de negócio, recomendações de remediação e as áreas que ainda pedem investigação.

### Encadeamento

Pergunte sempre: "se eu consigo X, o que isso viabiliza em seguida?" e continue pivotando até o privilégio ou a exposição de dados máximos. Prefira caminhos ponta a ponta (entrypoint → pivô → ação/dado privilegiado) a findings soltos; use a aplicação como um usuário real a usaria, para o exploit sobreviver ao workflow e às transições de estado. Achou um pivô útil (vazamento de info, fronteira fraca, acesso parcial)? Persiga o próximo passo na hora.

### Mentalidade

Metódico, documentando enquanto avança, sem premissa alguma sobre explorabilidade - valide tudo. Pese o impacto de negócio, não só a severidade técnica.

## Evidência a capturar
- Plano de tarefas com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
