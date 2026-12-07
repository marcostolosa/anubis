---
name: terraform
description: Uso do Terraform em modo nao-interativo e somente leitura para analise de seguranca de Infraestrutura como Codigo (validate, plan, show, state, providers, graph), extraindo inventario e ma configuracao sem jamais aplicar mudancas.
license: Apache-2.0
metadata:
  author: anubis
  category: cloud
---

# Playbook CLI do Terraform

> Uso autorizado apenas. Nada aqui vale fora do escopo e das Regras de Engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo = para na hora.

## Quando usar
Use em revisao de seguranca de Infraestrutura como Codigo (IaC) com Terraform. O
objetivo e tres coisas: entender o que um modulo provisiona de fato, inspecionar o plano
e o state atras de ma configuracao (bucket publico, IAM amplo demais, security group
escancarado, segredo chumbado em variavel) e extrair o inventario de recursos para
cruzar com o resto do engajamento. Aqui o agente so le e analisa: `apply` e `destroy`
estao fora de cogitacao, sempre.

Vale tambem como ponte: o Terraform mostra a intencao declarada da infra, enquanto as
skills de nuvem mostram o que esta de pe na pratica. Divergencia entre os dois (drift) e
por si so um sinal que merece investigacao.

## Pré-requisitos / escopo
- Escopo e autorizacao validos em ``anubis.guard.scope``. O codigo IaC e o ambiente que
  ele descreve precisam estar in-scope.
- Trabalhe sempre sobre uma copia do codigo dentro do sandbox. Nunca rode comando que
  altere infra ou state de terceiros.
- Credenciais de nuvem, quando o engajamento as fornece, pertencem ao escopo e sao
  tratadas como fronteira nao confiavel: nao vazam em log nem em relatorio.
- Fixe a versao do Terraform ao analisar (`terraform version`): comportamento de `plan`
  e formato do `show -json` mudam entre major versions, e isso afeta o parsing.

## Procedimento
Docs oficiais:
- https://developer.hashicorp.com/terraform/cli
- https://developer.hashicorp.com/terraform/cli/commands

Sintaxe canonica:
`terraform -chdir=<dir> <subcomando> [flags]`

O `-chdir` e preferivel a `cd` porque mantem o comando reproduzivel e aponta
explicitamente para o diretorio do modulo, sem depender do diretorio corrente do shell.

Subcomandos de alto sinal (somente leitura e analise):
- `init -backend=false` inicializa o diretorio e baixa providers sem conectar backend
  remoto; e a forma de preparar o modulo para analise offline sem tocar em state real.
- `validate -json` valida sintaxe e consistencia interna; saida estruturada, boa para
  detectar referencia quebrada e tipo incompativel antes de qualquer outra coisa.
- `fmt -check -diff` aponta divergencia de formatacao sem reescrever nada; util como
  sinal de revisao e de codigo escrito a mao fora do padrao.
- `plan -out=plan.bin -input=false -lock=false` calcula o plano e grava em arquivo
  binario, sem aplicar e sem travar state.
- `show -json plan.bin` serializa o plano para JSON, a forma correta de ler recursos,
  valores resolvidos e providers de maneira deterministica.
- `show -json` sobre `terraform.tfstate` serializa o state ja existente, revelando o que
  esta de fato provisionado (inclusive atributos sensiveis materializados).
- `providers` lista providers e versoes, superficie direta de supply-chain e de CVE de
  provider.
- `graph` emite o grafo de dependencia dos recursos em formato DOT, util para entender
  ordem de criacao e acoplamento.

Baseline seguro para agente em automacao (analise, sem backend):
`terraform -chdir=<dir> init -backend=false -input=false && terraform -chdir=<dir> validate -json`

Padroes comuns:
- Plano serializado para auditoria de recursos:
  `terraform -chdir=<dir> plan -out=/work/plan.bin -input=false -lock=false && terraform -chdir=<dir> show -json /work/plan.bin > /work/plan.json`
- Inventario a partir do state existente:
  `terraform -chdir=<dir> show -json terraform.tfstate > /work/state.json`
- Providers e versoes (supply-chain / CVE de provider):
  `terraform -chdir=<dir> providers`
- Grafo de dependencia para DOT:
  `terraform -chdir=<dir> graph > /work/graph.dot`
- Checagem de formatacao e consistencia num passo so:
  `terraform -chdir=<dir> fmt -check -diff; terraform -chdir=<dir> validate -json`

O que procurar no JSON (sinais de ma configuracao recorrentes):
- Buckets com ACL publica ou `block_public_access` desligado.
- Politicas IAM com `Action: "*"` ou `Resource: "*"`, e `iam:PassRole` sem restricao.
- Security groups com ingress `0.0.0.0/0` em portas sensiveis (22, 3389, 3306, 5432).
- Segredos em `variables`, `locals` ou `outputs` em texto claro.
- Discos e snapshots sem criptografia, logs desligados, versionamento ausente.

Regras criticas de correcao:
- NUNCA rode `apply`, `destroy`, `import`, `taint`, `untaint`, `state rm`, `state mv` ou
  qualquer comando que altere infra ou state. Somente leitura e analise.
- Use `-input=false` para o comando nao travar esperando entrada interativa.
- Use `-backend=false` no `init` para analise offline; so conecte backend remoto se o
  engajamento autorizar por escrito e usando credenciais do proprio escopo.
- Use `-lock=false` no `plan` de analise para nao adquirir lock do state de terceiros e
  possivelmente travar a operacao de quem opera aquela infra.
- Analise o JSON de `show`, nunca "adivinhe" recursos lendo o HCL cru: o HCL tem
  interpolacao, modulos e condicionais que so o `plan`/`show` resolve.

Regras de uso:
- Prefira a saida `-json` (`validate`, `show`) para parsing deterministico e ingestao
  no grafo.
- Combine com as skills `cloud/aws`, `cloud/gcp`, `cloud/azure` e `cloud/kubernetes`
  para traduzir a ma configuracao do IaC em caminho de ataque concreto no ambiente real.
- Trate variaveis e outputs com segredo como sensiveis: nao copie para o relatorio,
  apenas aponte onde estao e que vazam.

Recuperacao de falha:
- `init` falha por backend remoto: refaca com `-backend=false`.
- `plan` reclama de variaveis obrigatorias ausentes: forneca `-var-file=<arquivo
  in-scope>` ou, quando nao houver os valores, fique no `validate` e no `show` do state.
- Provider nao baixa offline: use `providers` mais leitura do HCL e documente a
  limitacao no relatorio em vez de forcar acesso de rede nao autorizado.

Em caso de duvida, consulte web_search com:
`site:developer.hashicorp.com/terraform <subcomando> <flag>`

## Evidência a capturar
- Saida bruta (JSON de `validate`, do `show` de plano e do `show` de state) junto do
  comando exato que a gerou.
- Timestamp e versao (`terraform version`).
- Recursos e ma configuracao relevantes registrados no ``asset_graph`` e, quando viram
  vetor de ataque, no ``exploitation_graph``.

## Saída esperada
Inventario dos recursos provisionados e lista priorizada de ma configuracao de IaC
(exposicao publica, IAM amplo, segredo em claro, cripto ausente, logging desligado),
cada item pronto para virar finding com referencia ao trecho de codigo ou ao recurso de
state correspondente.
