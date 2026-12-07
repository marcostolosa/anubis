---
name: quick
description: Passada rapida sob tempo apertado, atras das vulnerabilidades de alto impacto em vez de cobertura exaustiva
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Modo de teste rápido

> Opere so com autorizacao. Nada aqui tem validade fora do escopo/RoE carregado
> em ``anubis.guard``. Se o alvo esta fora de escopo, pare na hora.

## Quando usar
Quando o tempo é curto e o que conta é achar logo as falhas que doem - bypass de auth, RCE, controle de acesso quebrado - e não varrer a superfície inteira. Troque profundidade por amplitude nas áreas críticas.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Otimize para feedback rápido nos problemas que causam dano real. Deixe a enumeração exaustiva de lado e vá direto nas superfícies de maior valor.

### Fase 1: orientação rápida

**Com código-fonte (whitebox)**
- Parta das mudanças recentes - git diff, commits novos, arquivos tocados - onde bug fresco costuma morar.
- Rode uma triagem estática rápida nesses arquivos (`opengrep`, depois consultas `sg` direcionadas).
- Faça ao menos uma passada leve de AST (`sg` ou Tree-sitter) para não pular o mapeamento estrutural; prenda esses comandos a caminhos alterados ou de alto risco, sem despejar padrões no repo inteiro.
- Cheque secrets e dependências rapidamente (`gitleaks`, `trufflehog`, `trivy fs`), de preferência escopado nas áreas alteradas.
- Nos trechos alterados, marque o que é sensível: checagens de auth, tratamento de entrada, queries ao banco, operações de arquivo. Siga a entrada do usuário por esses caminhos e veja se algum controle foi mexido ou contornado.

**Sem código-fonte (blackbox)**
- Mapeie autenticação e os fluxos críticos de usuário.
- Liste endpoints expostos e entrypoints.
- Deixe a descoberta profunda de conteúdo de lado; teste o que já está acessível.

### Fase 2: alvos de alto impacto

Siga esta ordem de prioridade:

1. **Bypass de autenticação** - falhas de login, sessão, token.
2. **Controle de acesso quebrado** - IDOR, escalada de privilégio, autorização ausente.
3. **Execução remota de código** - injeção de comando, desserialização, SSTI.
4. **SQL injection** - endpoints de auth, busca, filtros.
5. **SSRF** - parâmetros de URL, webhooks, integrações.
6. **Secrets expostos** - credenciais hardcoded, chaves de API, arquivos de config.

O que não paga o tempo de um scan rápido: enumeração exaustiva de subdomínios, bruteforce completo de diretórios, information disclosure de baixa severidade e problemas teóricos sem PoC funcional.

### Fase 3: validação

- Confirme a explorabilidade com um PoC mínimo.
- Mostre impacto real, não risco no papel.
- Reporte cada finding assim que o confirmar, sem esperar o fim.

### Encadeamento

Ao achar uma primitiva forte (fraqueza de auth, ponto de injeção, acesso interno), tente de imediato um pivô de alto impacto para mostrar a severidade máxima. Não pare num "talvez" de baixo contexto: converta-o numa sequência de exploit concreta que chegue a ação privilegiada ou dado sensível.

### Diretrizes operacionais

- Use o browser para testar à mão, rápido, os fluxos críticos.
- Use o terminal para scans direcionados com presets rápidos (ex.: `nuclei` só com templates critical/high).
- Use o proxy para inspecionar o tráfego nos endpoints-chave.
- Deixe o fuzzing extenso de lado; mande apenas payloads direcionados.
- Só crie subagentes para tarefas paralelas de alta prioridade.

### Mentalidade

Pense como um bug hunter com o relógio correndo atrás de quick wins. Se algo parece explorável, valide rápido e siga. Não trave: se um vetor não rende logo, pivote para outro.

## Evidência a capturar
- Plano de tarefas com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
