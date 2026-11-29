---
name: terraform
description: Uso nao-interativo do Terraform para analise de IaC (validate, plan, show, state) em revisao de seguranca de infraestrutura, sem aplicar mudancas.
license: Apache-2.0
metadata:
  author: anubis
  category: cloud
---

# Playbook CLI do Terraform

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em revisao de seguranca de Infraestrutura como Codigo (IaC): entender o que um
modulo Terraform provisiona, inspecionar o plan e o state em busca de ma
configuracao (buckets publicos, IAM amplo, security groups abertos, segredos em
variaveis) e extrair o inventario de recursos. Leitura e analise apenas: o agente
nunca executa `apply`/`destroy`.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o codigo/
  ambiente IaC precisa estar in-scope.
- Trabalhe sobre copia do codigo no sandbox. Nunca rode comando que altere infra.
- Credenciais de nuvem, quando presentes, sao do engajamento e tratadas como
  untrusted boundary (nao vazar em log/relatorio).

## Procedimento
Docs oficiais:
- https://developer.hashicorp.com/terraform/cli
- https://developer.hashicorp.com/terraform/cli/commands

Sintaxe canonica:
`terraform -chdir=<dir> <subcomando> [flags]`

Subcomandos de alto sinal (somente leitura/analise):
- `init -backend=false` inicializa sem conectar backend remoto (analise offline)
- `validate -json` valida sintaxe/consistencia; saida estruturada
- `fmt -check -diff` aponta divergencia de formatacao (sinal de drift/revisao)
- `plan -out=plan.bin -input=false -lock=false` gera o plano (nao aplica)
- `show -json plan.bin` serializa o plano para JSON (parsing de recursos)
- `show -json` sobre `terraform.tfstate` serializa o state existente
- `providers` lista providers e versoes (superficie/supply-chain)
- `graph` emite o grafo de dependencia dos recursos

Baseline seguro para agente em automacao (analise, sem backend):
`terraform -chdir=<dir> init -backend=false -input=false && terraform -chdir=<dir> validate -json`

Padroes comuns:
- Plano serializado para auditoria de recursos:
  `terraform -chdir=<dir> plan -out=/work/plan.bin -input=false -lock=false && terraform -chdir=<dir> show -json /work/plan.bin > /work/plan.json`
- Inventario a partir de state existente:
  `terraform -chdir=<dir> show -json terraform.tfstate > /work/state.json`
- Providers e versoes (supply-chain / CVE de provider):
  `terraform -chdir=<dir> providers`
- Checagem de formatacao/consistencia:
  `terraform -chdir=<dir> fmt -check -diff; terraform -chdir=<dir> validate -json`

Regras criticas de correcao:
- NUNCA rode `apply`, `destroy`, `import`, `taint`, `state rm/mv` ou qualquer
  comando que altere infra ou state. So leitura/analise.
- Use `-input=false` para nao travar esperando entrada interativa.
- Use `-backend=false` no `init` para analise offline; so conecte backend remoto se
  o engajamento autorizar explicitamente e com credenciais do escopo.
- Use `-lock=false` no `plan` de analise para nao adquirir lock de state de terceiros.
- Analise o JSON de `show`, nunca "adivinhe" recursos a partir do HCL cru.

Regras de uso:
- Prefira a saida `-json` (`validate`, `show`) para parsing deterministico.
- Combine com as skills `cloud/aws`, `cloud/gcp`, `cloud/azure` e `cloud/kubernetes`
  para traduzir ma configuracao do IaC em caminho de ataque concreto.
- Trate variaveis/outputs com segredos como sensiveis; nao copie para o relatorio.

Recuperacao de falha:
- `init` falha por backend: refaca com `-backend=false`.
- `plan` pede variaveis: forneca `-var-file=<arquivo in-scope>` ou analise so com
  `validate`/`show` do state quando as variaveis nao estiverem disponiveis.
- Provider nao baixa offline: use `providers` + leitura do HCL e documente a limitacao.

Em caso de duvida, consulte web_search com:
`site:developer.hashicorp.com/terraform <subcomando> <flag>`

## Evidência a capturar
- Saida bruta (JSON de `validate`/`plan show`/`state show`) com o comando exato,
- Timestamp e versao (`terraform version`),
- Recursos e ma configuracao relevantes registrados no ``asset_graph`` e, quando
  viram vetor, no ``exploitation_graph``.

## Saída esperada
Inventario dos recursos provisionados e lista priorizada de ma configuracao de IaC
(exposicao publica, IAM amplo, segredos em claro), pronta para virar finding.
