---
name: gcp
description: Avaliação de GCP - IAM frouxo, bucket de Cloud Storage aberto, abuso do servidor de metadata e escalonamento de privilégio via service account
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Google Cloud Platform (GCP)

> Uso autorizado e nada além disso. O que está aqui só vale para o que o escopo/RoE
> carregado em ``anubis.guard`` permite. Caiu num projeto ou recurso fora de escopo? Para
> na hora.

## Quando usar
Puxe esta skill em qualquer trabalho que toque GCP: IAM frouxo, Cloud Storage aberto, metadata abusável e escalonamento via service account. Serve tanto para bater direto na API com credencial em mãos quanto para enumerar depois de já ter caído dentro de uma VM ou container. Sem credencial ainda? Comece pelo recon. Já tem shell num workload? Vá direto para metadata e enumeração autenticada.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); confirme que o
  alvo está in-scope antes do primeiro comando, lembrando que no GCP o limite de escopo é
  o projeto, e um ID de projeto errado te tira do engajamento.
- Sandbox de pé; proxy de evidência rodando sempre que houver tráfego HTTP para gravar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``), ciente de
  que enumeração IAM e listagem de recurso aparecem no Cloud Audit Logs.

## Procedimento
No GCP, má configuração entrega dado de projeto, chave de service account e caminho de movimento lateral por Compute, Cloud Storage, Cloud Functions e GKE. Quando o acesso à metadata depender de SSRF na aplicação, encadeie com a skill `ssrf` em vez de supor acesso direto.

### Superfície de ataque

**Identidade**
- Policies IAM: bindings em nível de projeto/folder/org
- Service accounts, chaves (JSON), Workload Identity, impersonation
- Escopos OAuth em compute e Cloud Functions

**Armazenamento e dados**
- Buckets e objetos do Cloud Storage (GCS)
- Datasets BigQuery, instâncias Cloud SQL, Firestore (ver skill `firebase`)
- Secret Manager, chaves Cloud KMS

**Compute**
- VMs do Compute Engine, Cloud Run, Cloud Functions, clusters GKE
- Servidor de metadata em `http://metadata.google.internal/computeMetadata/v1/`
- Startup scripts, instance templates, imagens custom

**Gestão**
- Cloud Console, CLI gcloud, Deployment Manager, buckets de state do Terraform
- Cloud Logging, Error Reporting, triggers do Cloud Build

### Reconhecimento

**Onde a credencial costuma estar**
- Chave JSON de service account largada em repositório, pipeline de CI/CD, arquivo `.env` ou bucket de backup
- Variável de ambiente `GOOGLE_APPLICATION_CREDENTIALS` apontando para o arquivo de chave
- Service account default do Compute Engine montada na VM, quase sempre com privilégio demais
- Token OAuth na config local do `gcloud` ou do browser (`~/.config/gcloud/`)

**Enumeração não autenticada**

Nunca use `gsutil` para checar acesso anônimo: ele pode acabar pegando a credencial de ambiente do `gcloud` ou a application-default e te dar um falso positivo de bucket público. Zere o `GOOGLE_APPLICATION_CREDENTIALS` e teste por HTTP puro, sem header de autenticação.

```
# Existência de bucket GCS (403 = existe mas é privado, 404 = não encontrado/região errada)
curl -I https://storage.googleapis.com/target-bucket/

# Listagem anônima (sem header Authorization; confirma List para allUsers/allAuthenticatedUsers)
curl https://storage.googleapis.com/target-bucket/

# Formas alternativas de URL
curl -I https://target-bucket.storage.googleapis.com/
```

**Enumeração autenticada**
```
gcloud auth list
gcloud config get-value project
gcloud projects get-iam-policy PROJECT_ID
gcloud iam service-accounts list
gcloud storage ls
gcloud compute instances list
gcloud container clusters list
```

### Vulnerabilidades principais

#### Cloud Storage mal configurado

- Bucket público: `allUsers` ou `allAuthenticatedUsers` ganhando `roles/storage.objectViewer` ou `objectAdmin`
- Bucket listável que entrega as chaves de objeto: backup, `.env`, `terraform.tfstate`, chave de SA
- Uniform bucket-level access desligado, deixando ACL legada em public-read passar por cima do IAM
- Signed URL com TTL alto demais ou cobrindo um prefixo de objeto largo demais

**Teste:**
```
gsutil iam get gs://BUCKET          # requer credenciais
curl https://storage.googleapis.com/BUCKET/   # checagem de listagem anônima
curl -I https://storage.googleapis.com/BUCKET/sensitive.sql
```

#### Escalação de privilégio em IAM

Trilhas de sempre; confirme cada uma com `gcloud iam` ou com o Policy Simulator antes de cravar que o principal a executa, porque IAM Condition e org policy podem cortar o caminho:

| Permissão | Escalação |
|------------|------------|
| `iam.serviceAccounts.actAs` + `compute.instances.create` | VM com SA privilegiada |
| `iam.serviceAccountKeys.create` | Exportar chave de SA com privilégio maior |
| `iam.serviceAccounts.setIamPolicy` | Conceder roles a si mesmo na SA |
| `cloudfunctions.functions.create` + `actAs` | Deploy de function como SA privilegiada |
| `run.services.create` (Cloud Run) + `actAs` | Deploy de serviço com SA admin |
| `storage.buckets.update` + `setIamPolicy` | Abrir bucket para o público ou para si |

**Teste:**
```
gcloud projects get-iam-policy PROJECT --flatten="bindings[].members" --filter="bindings.members:user:YOU"
gcloud iam roles list --project=PROJECT
```

#### Abuso do servidor de metadata

De qualquer execução de código numa VM GCP, num Cloud Run (quando o metadata estiver alcançável) ou num pod comprometido, o header `Metadata-Flavor: Google` é obrigatório; sem ele o servidor de metadata recusa a requisição:

```
curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token

curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
```

- A SA default de compute às vezes carrega a role `editor` no projeto inteiro (herança de projeto legado)
- O escopo OAuth pedido pela VM pode ser o `cloud-platform`, que libera acesso total à API
- Workload Identity mal configurado no GKE abre roubo de token de SA cruzando namespace

#### GKE mal configurado

- Dashboard ou UI exposto, com RBAC liberado para anônimo (a camada K8s em si está na skill `kubernetes`)
- Workload Identity não forçado: o pod acaba usando a SA do node, que tem permissão GCP ampla
- Proxy do `kubectl` aberto ou porta read-only do `kubelet` exposta
- Segredo largado em ConfigMap; imagem do GCR/Artifact Registry puxada sem autenticação

#### Cloud Functions / Cloud Run

- Function exposta por HTTP sem autenticação (deployada com `--allow-unauthenticated`)
- API key guardada em variável de ambiente, que aparece em `gcloud functions describe`
- Service account de runtime com privilégio demais (chega a `roles/editor`)
- Trigger de evento engolindo mensagem Pub/Sub que o atacante consegue publicar

#### BigQuery e Cloud SQL

- Dataset público: `allUsers` colado no IAM do dataset
- Cloud SQL exposto com IP público e senha fraca, ou sem senha nenhuma
- Snapshot exportado parando num bucket GCS público

#### Secret Manager e KMS

- `secretmanager.versions.access` dado a principal que não deveria ter, liberando leitura do segredo
- Segredo vazando para log porque foi parar em variável de ambiente de Cloud Function mal configurada
- IAM da cryptoKey do KMS com `allAuthenticatedUsers`, abrindo a chave para qualquer conta Google

### Técnicas avançadas

**State do Terraform no GCS**
- Um `terraform.tfstate` num bucket listável entrega o inventário inteiro de recurso e, não raro, segredo em texto plano

**Cadeia de impersonation de service account**
- `roles/iam.serviceAccountTokenCreator` sobre a SA alvo deixa você gerar access token de curta duração em nome dela

**Buraco de policy em org ou folder**
- Deny policy que não foi aplicada no nível do projeto; o projeto filho acaba herdando o IAM permissivo do folder

### Metodologia de teste

1. **Achar credencial** - chave em código, metadata, SSRF e bucket público, até sair uma SA ou um token
2. **Identificar o principal** - `gcloud auth list` e o IAM efetivo do projeto para saber quem você é
3. **Enumerar storage** - bucket público ou listável, e nome de objeto sensível dentro deles
4. **Caminhos de escalação** - mapeie `actAs`, criação de chave e permissão de deploy de function
5. **Metadata** - de qualquer shell num workload GCP, puxe o token da SA e os escopos OAuth dele
6. **Camada GKE** - pivote do IAM GCP para dentro do cluster (junte com a skill `kubernetes`)

### Validação

1. Leitura ou listagem de objeto GCS sem autorização, com a URL do bucket e a chave do objeto no registro
2. Caminho de escalonamento IAM descrito com o binding exato de role/member e o acesso que ele destrava
3. Roubo de token pela metadata a partir do contexto de compute, com o escopo do token registrado e tarjado
4. ID do projeto, nome do recurso e a causa raiz do binding IAM, tudo documentado
5. Fechamento do ciclo: a correção proposta barra a combinação exata de principal, permissão e recurso

### Falsos positivos

- Bucket de assets estáticos público de propósito, sem nenhum objeto sensível
- Servidor de metadata que você não alcança do contexto em teste (não há RCE nem SSRF)
- Token de SA da metadata limitado a `devstorage.read_only` num único bucket: anote o escopo, não é comprometimento total
- `403` no HEAD do bucket, que prova existência e não conteúdo legível

### Impacto

- Exfiltração em massa de dado vindo de backup GCS, BigQuery ou Cloud SQL
- Tomada de projeto ou de org inteira por roubo de chave de SA ou escalonamento IAM
- Movimento lateral saindo de um pod GKE e chegando no plano de controle da nuvem
- Exposição regulatória: PII em bucket público ou em export mal guardado

### Dicas práticas

1. Cheque sempre as duas camadas: `gsutil iam get` (autenticado) e `curl` anônimo - IAM e ACL não contam a mesma coisa
2. Em bucket público, cace chave de service account `*.json` e arquivo `terraform.tfstate`; são os achados que mais rendem
3. O e-mail da SA default de compute segue o padrão `PROJECT_NUMBER-compute@developer.gserviceaccount.com`
4. Junte com a skill `kubernetes` sempre que o alvo rodar em GKE
5. App Firebase quase sempre tem um projeto GCP por baixo - pivote da config web para o ID do projeto GCP

### Resumo

Do lado defensivo, GCP seguro é IAM de menor privilégio, nenhum caminho de dado público, metadata e escopo OAuth apertados no compute e chave de service account bem guardada. Do lado ofensivo, a regra é enumerar a partir de qualquer credencial ou shell que aparecer: mesmo leitura somente do GCS costuma entregar os artefatos que armam o escalonamento.

## Evidência a capturar
- Requisição e resposta HTTP na íntegra (o par request/response gravado pelo proxy),
- PoC mínimo que roda de ponta a ponta, com o passo a passo exato de reprodução,
- Resultado observado que prova o impacto: dado vazado, código executado ou controle contornado.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``), cada um com severidade, CVSS, classificação OWASP e a evidência vinculada.
