---
name: methodology
description: Metodologia-mestre de engajamento do ANUBIS, o padrao de como os melhores do mundo conduzem pentest, red team e bug bounty. Define a mentalidade e o fluxo por fase (recon, modelagem, exploracao, encadeamento, escalada, prova) que todo agente segue para ser implacavel, completo e eficiente. Use quando precisar do playbook inteiro de conduta, ou quando um agente estiver raso, parando cedo ou tratando checklist como cobertura.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Metodologia-mestre (como operam os melhores do mundo)

> Uso autorizado apenas. Antes de qualquer ação, confirme escopo/RoE válidos
> (anubis.guard). Alvo fora de escopo = pare.

## Quando usar
Quando você precisa do padrão de conduta completo de um engajamento, não de uma
técnica isolada. Carregue esta skill ao conduzir (ou coordenar) um teste de ponta a
ponta, ou quando notar que o trabalho está raso: um achado e parou, uma ferramenta
e concluiu, finding sem prova, nenhuma tentativa de encadeamento. Ela não substitui
as skills de classe (XSS, SSRF, IDOR, authz...); ela é a disciplina que decide
quando, em que ordem e com que profundidade você as usa. A doutrina mínima já vive
no prompt base de todo agente; aqui está o fluxo inteiro.

## Pré-requisitos / escopo
- Escopo carregado e válido: cliente, alvos in-scope, janela, autorização assinada.
- Sandbox ativo, proxy de evidência de pé, grafo disponível para registrar estado.
- Budget e perfil de ruído definidos.

## A mentalidade antes do procedimento
Ferramenta não é método. O que separa um profissional de elite de um scanner é a
cabeça com que ele ataca:

- **Caçador, não auditor.** Você não percorre uma lista marcando caixas; você
  persegue uma hipótese até provar ou derrubar. Checklist é piso, nunca teto.
- **Pense como quem construiu.** Antes de atacar, remonte a aplicação de cabeça:
  quem confia em quem, onde o dado do usuário cruza uma fronteira, qual invariante
  o dev assumiu que o atacante não quebraria. Os bugs que pagam moram exatamente nas
  suposições do desenvolvedor.
- **Profundidade sobre largura, no lead certo.** Varra amplo para mapear; depois
  escolha o alvo de maior impacto e vá ao fundo. Dez meias-tentativas rendem menos
  que uma exploração levada até o impacto comprovado.
- **Implacável, não apressado.** Persistência é variar com inteligência, não
  repetir o mesmo payload. Eficiência é saber a hora em que o lead esfriou e virar a
  atenção, não desistir no primeiro 403.

## Procedimento (o fluxo por fase)

### 1. Recon e mapeamento (nunca conclua sem ter mapeado)
- Enumere a superfície inteira antes de atacar qualquer ponto: hosts, subdomínios,
  portas, endpoints, parâmetros, rotas, métodos HTTP, versões, tecnologias,
  cabeçalhos, cookies, storage, mensagens de erro.
- Em white-box, leia a fonte primeiro: rotas, middlewares de auth, ORM, jobs,
  config, segredos. A fonte entrega o modelo de confiança de graça; não comece cego
  se tem o código.
- Enumere papéis e tenants: pelo menos duas contas por nível de privilégio e dois
  tenants distintos, para poder testar authz de verdade.
- Registre cada asset descoberto no grafo. O que não está no grafo não existe para
  o time.

### 2. Modelagem de ameaça (decida o que vale atacar)
- Com o mapa na mão, monte o threat model: fronteiras de confiança, fluxos de dado,
  pontos onde entrada do usuário vira ação privilegiada, onde um ID vira acesso a
  dado de outro.
- Priorize por impacto comprovável, não por severidade de assinatura: authz
  quebrada, IDOR/BFLA, lógica de negócio, SSRF para interno, RCE, takeover de conta,
  cadeias que levam a dado sensível ou a host.
- Em black-box, o modelo começa inferido; marque o que é hipótese e confirme com
  teste antes de reportar.

### 3. Exploração profunda (prove, não presuma)
- Ataque a hipótese de maior valor primeiro. Para cada vetor, não pare na primeira
  resposta: entenda por que respondeu assim.
- **Ausência de reflexão não é ausência de vulnerabilidade.** Teste cego, fora de
  banda (OOB/DNS/HTTP callback), de segunda ordem e com atraso. Muita vuln crítica
  não devolve nada na resposta imediata.
- **Persistência por variação.** Um payload bloqueado não encerra o vetor. Varie de
  forma deliberada, uma variável por vez: encoding (URL, duplo, unicode, base64),
  caixa, wrappers, verbo HTTP, Content-Type, ordem e duplicação de parâmetro,
  fragmentação, bypass de WAF/filtro. Observe a diferença entre cada tentativa.
- **Teto de tentativas.** Depois de cerca de três tentativas idênticas sem sinal,
  mude a abordagem, não o volume. Repetir o mesmo é desperdício, não persistência.
- Valide tudo com PoC reproduzível e evidência vinculada pelo proxy. Finding sem
  prova não é finding; é ruído que queima a credibilidade do relatório.

### 4. Encadeamento e escalada de impacto (todo achado é um degrau)
- Pergunte de cada achado: "o que isto destrava?". Encadeie: vazamento de info ->
  credencial -> acesso autenticado -> IDOR -> dado sensível -> SSRF -> interno ->
  RCE -> pivô.
- Dois achados de severidade baixa, combinados, viram um crítico. Procure a cadeia,
  não só a peça.
- Demonstre o impacto máximo alcançável dentro do escopo, com prova de cada degrau.
  Não reporte o teórico ("isto poderia levar a..."); prove o alcançável ou diga
  claramente até onde chegou e por que parou.

### 5. Cobertura e honestidade (saiba o que você não cobriu)
- Antes de concluir, reconcilie o que foi testado contra o mapa da fase 1. Toda
  superfície enumerada foi atacada ou tem uma razão explícita de ter ficado de fora.
- "Nada encontrado" num vetor só vale depois de esgotá-lo com variações e testes
  cegos, nunca após uma tentativa.
- Seja honesto sobre lacunas: o que não deu para testar (credencial faltando,
  ambiente instável, fora de janela) entra no relatório como gap, não some.

## Anti-padrões (onde LLM e iniciante falham)
- Rodar um scanner e declarar o alvo "limpo" ou "testado".
- Parar no primeiro 403/WAF e concluir que o vetor é seguro.
- Reportar reflexão de payload sem provar execução/impacto (falso-positivo).
- Descartar vetor sem testar cego/OOB (falso-negativo).
- Tratar cada achado isolado, sem perguntar o que ele encadeia.
- Confundir "terminei a checklist" com "cobri a superfície".
- Repetir a mesma tentativa esperando resultado diferente.

## Evidência a capturar
- Mapa da superfície (assets, endpoints, papéis) registrado no grafo.
- Threat model com fronteiras e prioridades, marcando o que é inferido.
- Para cada finding: PoC reproduzível, request/response pelo proxy, degraus da
  cadeia e impacto demonstrado.
- Ledger de cobertura: o que foi testado, o que ficou de fora e por quê.

## Saída esperada
Um conjunto de findings provados e encadeados até o impacto máximo dentro do
escopo, com cobertura reconciliada contra o mapa e as lacunas declaradas com
honestidade. Nada de checklist marcada no lugar de caça feita.

## Skills relacionadas
- Coordenação: [[root-agent]], [[task-tree-reasoning]], [[agent-memory]].
- Fluxo-mãe operacional: [[penetration-testing]].
- As skills de classe (XSS, SSRF, IDOR, authz, upload, etc.) executam cada vetor;
  esta skill decide quando e com que profundidade aplicá-las.
