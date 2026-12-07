---
name: fix-vulnerabilities
description: "Remediacao: constroi o patch minimo e seguro para um finding ja provado e confirma que ele corrige sem quebrar o comportamento legitimo"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Fix Vulnerabilities

> So com autorizacao. Fora do escopo/RoE carregado em ``anubis.guard`` nada
> aqui se aplica. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Depois que o finding ja esta provado, pra propor a correcao (apply_patch) no codigo-fonte
autorizado e confirmar que ela fecha o exploit. Entra no fim do fluxo, recebendo o que
`find-vulnerabilities-in-code` entregou com PoC.

## Pré-requisitos / escopo
- Codigo in-scope e gravavel no sandbox; finding ja provado com PoC em maos.

## Procedimento

### 1. Triagem
Ordene o trabalho por severidade: critico, alto, medio, baixo. Todo finding que chegou
aqui ja foi validado com PoC, entao nao descarte nenhum como falso-positivo sem antes
reproduzir o PoC voce mesmo. Se o PoC nao reproduz na sua mao, isso ja e um dado, mas
investigue o porque antes de arquivar - pode ser diferenca de ambiente, nao ausencia do
bug.

### 2. Corrigir
Corrigir bem e atacar a causa, nao o sintoma, e mexer o minimo possivel pra nao arrastar
regressao junto.

1. Reproduza com o PoC do finding quando viavel. E o seu baseline: sem ele voce nao tem
   como provar depois que a correcao fechou mesmo.
2. Localize a causa-raiz: o ponto exato onde a confianca e violada, nao so onde o erro
   aparece. Parametrize toda query em vez de bloquear uma string; imponha a autorizacao
   no handler em vez de esconder o endpoint.
3. Prefira a defesa embutida do framework (parametrizacao de ORM, auto-escape de
   template, middleware de CSRF, autorizacao centralizada) a sanitizacao ad-hoc.
   Defesa do framework ja foi testada em producao por muita gente; a sua gambiarra, nao.
4. Mantenha o diff enxuto e siga os padroes que o repositorio ja usa.

Classes comuns de finding e a correção esperada:

| Classe | Correção na causa-raiz |
| --- | --- |
| Injeção (SQL/NoSQL/cmd) | parametrização/escape no sink |
| IDOR / controle de acesso quebrado | checagem de autorização em nível de objeto |
| SSRF | allowlist mais bloqueio de faixas internas |
| XSS | encoding de saída ciente de contexto mais CSP |
| Exposição de segredo | rotacionar o segredo E removê-lo do código/histórico |
| Autenticação | corrigir a checagem no servidor (nunca no cliente) |

### 3. Verificar reexecutando o teste
Depois de corrigir, reescaneie recortado so na area alterada e confirme que o finding
sumiu. Reescanear o repo inteiro aqui e desperdicio: o que voce quer saber e se aquele
ponto fechou.

- Recorte por diff: `anubis scan -n --scan-mode quick --diff --diff-base <base> --target ./repo`.
  Resolva a base real do branch em vez de assumir `origin/main` (muitos repos usam
  `master`/`develop`). Não caia num palpite como `HEAD~1`: num branch de vários
  commits ele cobriria só o último. Se nenhuma base resolver, pergunte ao operador.
- Ou reexecute focado no finding original por instrução, sem base de diff: "verifique
  se a SQL injection em app/api/search.py foi corrigida; PoC original: <poc>".
- Saída não-zero = ainda há finding (leia e itere); zero = limpo PARA O QUE FOI
  ANALISADO. Antes de confiar no zero, confirme que a rodada não foi cortada por
  budget e dê budget suficiente para terminar.
- Reexecute o PoC manualmente quando for uma requisição/script simples - é o sinal
  mais rápido e mais confiável.
- Rode a suíte de testes do projeto para garantir que a correção não quebrou
  comportamento legítimo (ver `fix-verification`).

### 4. Reportar
Resuma por finding: severidade, causa-raiz, correcao aplicada (arquivo:linha) e
resultado da verificacao (reescaneio limpo / PoC nao reproduz mais). Nunca inclua
segredo vivo no relatorio; se um segredo vazou, declare que a rotacao e obrigatoria -
remover do codigo nao basta se o valor ja estava exposto. Registre tambem o risco
residual que sobra depois do patch, pra ninguem assumir que o problema fechou 100%.

## Evidência a capturar
Cada passo precisa de evidência literal vinculada ao finding: requests e responses,
saídas de comando, o PoC. Sem evidência o item não é marcado como provado.

## Saída esperada
O diff proposto, mais a verificação de que o PoC foi mitigado e de que nada óbvio
quebrou.
