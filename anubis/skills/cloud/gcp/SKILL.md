---
name: gcp
description: Teste de segurança em nuvem GCP cobrindo más configurações de IAM, buckets de storage públicos, abuso de metadata e escalação de privilégio via service account
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/cloud/gcp.md
---

# Google Cloud Platform (GCP)

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança em nuvem GCP cobrindo más configurações de IAM, buckets de storage públicos, abuso de metadata e escalação de privilégio via service account

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Más configurações no GCP expõem dados de projeto, chaves de service account e caminhos de movimento lateral por Compute, Cloud Storage, Cloud Functions e GKE. Esta skill cobre teste direto de API GCP e enumeração pós-comprometimento a partir de VMs/containers. Para acesso a metadata mediado por SSRF, combine com a skill `ssrf`.

### Superfície de Ataque

**Identidade**
- Policies IAM: bindings em nível de projeto/folder/org
- Service accounts, chaves (JSON), Workload Identity, impersonation
- Escopos OAuth em instâncias de compute e Cloud Functions

**Armazenamento e Dados**
- Buckets e objetos do Cloud Storage (GCS)
- Datasets BigQuery, instâncias Cloud SQL, Firestore (veja a skill `firebase`)
- Secret Manager, chaves Cloud KMS

**Compute**
- VMs do Compute Engine, Cloud Run, Cloud Functions, clusters GKE
- Servidor de metadata em `http://metadata.google.internal/computeMetadata/v1/`
- Startup scripts, instance templates, imagens custom

**Gestão**
- Cloud Console, CLI gcloud, Deployment Manager, buckets de state do Terraform
- Cloud Logging, Error Reporting, triggers do Cloud Build

### Reconhecimento

**Descoberta de credenciais**
- Chaves JSON de service account em repositórios, CI/CD, `.env`, buckets de backup
- Variável de ambiente `GOOGLE_APPLICATION_CREDENTIALS`
- Service account default do Compute Engine nas VMs (frequentemente sobreprivilegiada)
- Tokens OAuth na config local/de browser do `gcloud` (`~/.config/gcloud/`)

**Enumeração não autenticada**

Evite `gsutil` para checagens anônimas — ele pode usar credenciais ambiente do `gcloud` ou application-default e produzir falsos achados de bucket público. Remova `GOOGLE_APPLICATION_CREDENTIALS` e use HTTP não autenticado.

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

#### Más configurações de Cloud Storage

- Buckets públicos: `allUsers` ou `allAuthenticatedUsers` com `roles/storage.objectViewer` ou `objectAdmin`
- Buckets listáveis revelando chaves de objeto: backups, `.env`, `terraform.tfstate`, chaves de SA
- Uniform bucket-level access desabilitado com ACL legada public-read
- Signed URL com TTL excessivo ou prefixo de objeto amplo demais

**Teste:**
```
gsutil iam get gs://BUCKET          # requer credenciais
curl https://storage.googleapis.com/BUCKET/   # checagem de listagem anônima
curl -I https://storage.googleapis.com/BUCKET/sensitive.sql
```

#### Escalação de privilégio em IAM

Caminhos de escalação comuns (confirme com `gcloud iam` / policy simulator):

| Permissão | Escalação |
|------------|------------|
| `iam.serviceAccounts.actAs` + `compute.instances.create` | VM com SA privilegiada |
| `iam.serviceAccountKeys.create` | Exportar chave de SA com privilégio maior |
| `iam.serviceAccounts.setIamPolicy` | Conceder roles a si mesmo na SA |
| `cloudfunctions.functions.create` + `actAs` | Fazer deploy de function como SA privilegiada |
| `run.services.create` (Cloud Run) + `actAs` | Fazer deploy de serviço com SA admin |
| `storage.buckets.update` + `setIamPolicy` | Abrir bucket para o público ou para si |

**Teste:**
```
gcloud projects get-iam-policy PROJECT --flatten="bindings[].members" --filter="bindings.members:user:YOU"
gcloud iam roles list --project=PROJECT
```

#### Abuso do servidor de metadata

A partir de qualquer execução de código em VM GCP, Cloud Run (se o metadata estiver acessível) ou pod comprometido:

```
curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token

curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
```

- A SA default de compute pode ter a role `editor` no projeto (projetos legados)
- Os escopos OAuth solicitados podem permitir acesso total a `cloud-platform`
- Má configuração de Workload Identity no GKE → roubo de token de SA entre namespaces

#### Más configurações de GKE

- Dashboard/UI exposto, RBAC anônimo (veja a skill `kubernetes` para a camada K8s)
- Workload Identity não forçado; pods usam a SA do node com permissões GCP amplas
- Proxy do `kubectl` ou porta read-only do `kubelet` expostos
- Segredos em ConfigMaps; imagens do GCR/Artifact Registry sendo puxadas sem autenticação

#### Cloud Functions / Cloud Run

- Functions disparadas por HTTP sem autenticação (`--allow-unauthenticated`)
- Variáveis de ambiente contendo API keys (`gcloud functions describe`)
- Service account de runtime sobreprivilegiada (`roles/editor`)
- Triggers de evento aceitando mensagens Pub/Sub controladas pelo atacante

#### BigQuery e Cloud SQL

- Datasets públicos (`allUsers` no IAM do dataset)
- Cloud SQL com IP público e senha fraca ou ausente
- Snapshots exportados em buckets GCS públicos

#### Secret Manager e KMS

- `secretmanager.versions.access` concedido a principals não previstos
- Segredos replicados em logs por variáveis de ambiente de Cloud Functions mal configuradas
- IAM de cryptoKey do KMS com `allAuthenticatedUsers`

### Técnicas avançadas

**State do Terraform no GCS**
- `terraform.tfstate` em bucket listável → todos os endereços de recurso, às vezes segredos em texto plano

**Cadeia de impersonation de service account**
- `roles/iam.serviceAccountTokenCreator` na SA alvo → access tokens de curta duração

**Lacunas de policy em org/folder**
- Deny policies em nível de projeto não aplicadas; projeto filho herda IAM permissivo do folder

### Metodologia de teste

1. **Descobrir credenciais** — Chaves em código, metadata, SSRF, buckets públicos
2. **Identificar o principal** — `gcloud auth list`, IAM efetivo do projeto
3. **Enumerar storage** — Buckets públicos/listáveis, nomes de objeto sensíveis
4. **Caminhos de escalação** — Mapear `actAs`, criação de chave, permissões de deploy de function
5. **Metadata** — De qualquer shell em workload GCP, buscar token de SA e escopos
6. **Camada GKE** — Pivô do IAM GCP para o cluster (combine com a skill `kubernetes`)

### Validação

1. Demonstrar leitura/listagem não autorizada de objeto GCS com a URL do bucket e a chave do objeto
2. Mostrar o caminho de escalação IAM com o binding exato de role/member e o acesso resultante
3. Provar o roubo de token de metadata a partir do contexto de compute com o escopo do token tarjado
4. Documentar o ID do projeto, o nome do recurso e a causa raiz do binding IAM
5. Confirmar que a correção bloqueia a combinação específica de principal/permissão/recurso

### Falsos positivos

- Bucket de assets estáticos intencionalmente público, sem objetos sensíveis
- Servidor de metadata inalcançável a partir do contexto testado (sem RCE/SSRF)
- Token de SA vindo da metadata só com `devstorage.read_only` em um único bucket (anote o escopo, não é comprometimento total)
- `403` no HEAD do bucket indicando existência mas não conteúdo legível

### Impacto

- Exfiltração massiva de dados de backups GCS/BigQuery/Cloud SQL
- Comprometimento de projeto ou org via roubo de chave de SA ou escalação IAM
- Movimento lateral de pod GKE para o plano de controle da nuvem
- Exposição regulatória (PII em buckets públicos ou exports)

### Dicas práticas

1. Cheque sempre os dois: `gsutil iam get` e `curl` anônimo — as camadas IAM e ACL diferem
2. Procure em buckets públicos por chaves de service account `*.json` e `terraform.tfstate`
3. Email da SA default de compute: `PROJECT_NUMBER-compute@developer.gserviceaccount.com`
4. Combine com a skill `kubernetes` quando o alvo roda em GKE
5. Apps hospedados no Firebase costumam usar um projeto GCP por baixo — pivote do web para o ID do projeto GCP nas configs

### Resumo

Segurança em GCP exige IAM de menor privilégio, nenhum caminho de dados público, metadata/escopos apertados no compute e chaves de service account protegidas. Enumere a partir de qualquer credencial ou shell — até acesso somente leitura ao GCS costuma revelar artefatos de escalação.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
