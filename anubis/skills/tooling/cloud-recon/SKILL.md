---
name: cloud-recon
description: "Enumeracao e auditoria de nuvem direto da CLI: quem sou eu e o que posso com awscli/enumerate-iam, varredura de misconfig multi-cloud via ScoutSuite e Prowler (AWS/Azure/GCP), exploracao de AWS com Pacu e caca em cluster Kubernetes com kubectl/kube-hunter."
license: Apache-2.0
metadata:
  author: anubis
  category: cloud
---

# Playbook CLI de recon de nuvem

> Uso autorizado apenas. Nada aqui vale fora do escopo e das Regras de Engajamento
> carregados em ``anubis.guard``. Pisou numa conta, subscription, projeto ou cluster
> que nao esta no escopo? Para na hora e nao toca.

## Quando usar
Puxe este playbook sempre que o engajamento encostar em algum ambiente de nuvem
(AWS, Azure ou GCP) ou num cluster Kubernetes, e tambem no momento em que cair na sua
mao uma credencial de nuvem: access key, token STS, service account JSON, kubeconfig.
A primeira pergunta a responder com uma credencial nova e "quem sou eu e ate onde eu
vou", e e exatamente isso que as ferramentas daqui resolvem.

Esta skill e o manual das FERRAMENTAS. A metodologia de ataque por provedor fica nas
skills `cloud/aws`, `cloud/azure`, `cloud/gcp` e `cloud/kubernetes`; use-as em conjunto:
aqui voce coleta o dado bruto, la voce transforma em caminho de ataque.

## Pré-requisitos / escopo
- Escopo e autorizacao validos em ``anubis.guard.scope``. A conta, subscription,
  projeto ou cluster precisa estar dentro do escopo. Nuvem vaza para fora do escopo com
  uma facilidade perigosa: uma credencial pode enxergar recursos de outra conta, uma
  role assumida pode cruzar fronteiras de organizacao. Confirme o perimetro antes de
  cada comando e, na menor duvida, pare e pergunte.
- Ferramentas esperadas no sandbox: `aws` (awscli), `scout` (ScoutSuite), `prowler`,
  `pacu`, `enumerate-iam` (em `/opt/enumerate-iam`), `kubectl` e `kube-hunter`. Confirme
  a presenca e a versao de cada uma antes de depender dela.
- Credenciais entram por variavel de ambiente (`AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` para credencial temporaria) ou via
  `aws configure`/perfil nomeado (`--profile <nome>`). Para Azure, `az login`; para GCP,
  `gcloud auth`. NUNCA registre o valor da credencial em claro no relatorio ou no grafo:
  anote apenas o identificador (ARN, nome do perfil, subject) e o que ela pode fazer.
- Prefira uma region explicita (`--region <reg>` ou `AWS_DEFAULT_REGION`) para resultado
  deterministico, e lembre que boa parte dos servicos IAM e global.

## Procedimento
Docs oficiais de apoio:
- https://docs.aws.amazon.com/cli/latest/reference/
- https://github.com/nccgroup/ScoutSuite
- https://github.com/prowler-cloud/prowler
- https://github.com/RhinoSecurityLabs/pacu

### Identidade e permissoes (AWS)
Comece sempre descobrindo quem a credencial representa, depois mapeie o que ela alcanca.
```
aws sts get-caller-identity                          # quem sou eu: conta, ARN, userId
aws sts get-caller-identity --output json             # mesma coisa em JSON p/ o grafo
python /opt/enumerate-iam/enumerate-iam.py --access-key <AK> --secret-key <SK>   # forca bruta de chamadas de API p/ inferir permissoes
aws s3 ls                                             # buckets que a credencial enxerga
aws iam list-users ; aws iam list-roles               # inventario de identidades (se tiver permissao)
aws iam get-account-authorization-details             # dump completo de politicas (se autorizado): ouro p/ escalonamento
```
O `enumerate-iam` e util justamente quando `iam:ListAttachedUserPolicies` e companhia
estao negados: ele chama centenas de APIs em modo so leitura e reporta quais retornam
sucesso, revelando permissoes efetivas sem precisar ler a politica. Para credencial
temporaria, exporte tambem o `AWS_SESSION_TOKEN` antes de rodar, senao as chamadas
falham com erro de assinatura.

### Auditoria (multi-cloud, somente leitura)
ScoutSuite e Prowler coletam e avaliam configuracao; nao exploram nada.
```
scout aws                                             # ScoutSuite: relatorio HTML navegavel de misconfig (AWS)
scout azure --cli ; scout gcp                          # Azure (reusa sessao do az) e GCP
prowler aws                                           # Prowler: bateria de checks (CIS, PCI, HIPAA, etc.)
prowler aws --severity critical high                  # foca so no que dá relatorio
prowler aws --services s3 iam ec2                      # limita aos servicos in-scope p/ reduzir ruido e tempo
prowler aws -M json-ocsf                               # saida JSON OCSF p/ parsing e ingestao no grafo
```
O ScoutSuite gera um pacote HTML completo: bom para visao panoramica e para evidencia
visual no relatorio. O Prowler e mais granular e mais facil de cortar por severidade e
servico, e a saida estruturada casa melhor com automacao. Rodar os dois e comum: um
confirma o outro e cada um pega misconfig que o outro deixa passar.

### Exploracao de AWS (interativo)
```
pacu                                                  # framework modular de exploracao de AWS
```
O Pacu abre um console proprio. Dentro dele voce cria uma sessao, importa as chaves
(`import_keys`), roda `whoami` para ver o contexto e usa `ls` para listar modulos por
categoria (enum, escalation, persistence, exfil, etc.). Diferente dos auditores, o Pacu
ALTERA estado quando usa modulos de escalonamento, persistencia ou criacao de recursos:
trate cada modulo como acao potencialmente destrutiva e so rode os de enum sem
autorizacao explicita para ir alem.

### Kubernetes
```
kubectl auth can-i --list                             # o que a credencial atual pode fazer no cluster
kubectl auth can-i create pods --all-namespaces        # checa uma permissao especifica de alto impacto
kubectl get pods,secrets,roles,rolebindings -A         # inventario amplo (se permitido)
kubectl get secrets -A -o json                         # dump de secrets (se autorizado): cheque por tokens e chaves
kube-hunter --remote <IP_DO_CLUSTER>                   # caca de vulns no cluster, visao externa
kube-hunter --pod                                      # caca a partir de dentro de um pod (se tiver foothold)
```
O `kubectl auth can-i --list` e a resposta mais rapida para "o que esse token faz".
Secrets de Kubernetes sao guardados em base64, nao criptografados: um `get secrets` com
permissao costuma entregar credenciais de banco, tokens de service account e chaves de
API de uma vez. O `kube-hunter --pod` muda a perspectiva para dentro do cluster e e o
caminho natural depois de comprometer um pod.

### Regras de uso
- Prefira SEMPRE acoes de leitura e enumeracao. Nao crie, altere nem derrube recurso sem
  autorizacao explicita por escrito.
- ScoutSuite e Prowler sao auditores e nao exploram; Pacu e kube-hunter (em alguns
  modos) tocam no ambiente, entao trate-os como ferramentas ativas.
- Credencial de nuvem escapa do escopo com facilidade. So audite a conta, projeto ou
  cluster autorizado, mesmo que a credencial enxergue mais.
- Para credencial temporaria, respeite a janela de validade do token: se expirar no meio
  da coleta, reautentique em vez de insistir em chamadas que vao falhar.

## Evidência a capturar
- O `get-caller-identity` (contexto da credencial), a permissao perigosa concreta
  (`s3:*`, `iam:PassRole`, `iam:CreatePolicyVersion`, `sts:AssumeRole` amplo), o recurso
  exposto (bucket publico, secret legivel, snapshot compartilhado) e o check do
  Prowler/ScoutSuite com seu identificador.
- Nunca o valor cru da credencial: so o identificador e o alcance.
- Timestamp de cada coleta e versao da ferramenta, tudo vinculado ao finding
  correspondente para rastreabilidade.

## Saída esperada
Identidade e permissoes efetivas da credencial, lista de misconfigs priorizada por
severidade (Prowler/ScoutSuite), recursos expostos e, principalmente, o caminho de
escalonamento de privilegio ou movimento lateral viavel dentro da nuvem ou do cluster,
tudo registrado no grafo e pronto para virar finding.
