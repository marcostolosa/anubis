---
name: aws
description: Teste de segurança em nuvem AWS cobrindo más configurações de IAM, exposição de S3, abuso de metadata e caminhos de escalação de privilégio
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/cloud/aws.md
---

# Segurança em Nuvem AWS

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança em nuvem AWS cobrindo más configurações de IAM, exposição de S3, abuso de metadata e caminhos de escalação de privilégio

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Más configurações na AWS expõem credenciais, dados e caminhos de movimento lateral com frequência. Esta skill cobre teste direto de API AWS e enumeração pós-comprometimento a partir de workloads EC2/Lambda/container. Para acesso a metadata mediado por SSRF, combine com a skill ssrf.

### Superfície de Ataque

**Identidade**
- Usuários, roles, grupos e policies IAM (inline e gerenciadas)
- Access keys, session tokens, federação SSO/SAML
- Roles cross-account, trust policies, permission boundaries

**Armazenamento e Dados**
- Buckets S3, objetos, bucket policies, ACLs, ajustes de Block Public Access
- Snapshots EBS, snapshots RDS, AMIs compartilhadas publicamente
- Secrets Manager, SSM Parameter Store, chaves KMS

**Compute**
- Instâncias EC2, funções Lambda, tasks ECS/EKS
- Serviço de metadata de instância (IMDSv1/v2) em `169.254.169.254`
- User data, launch templates, AMIs

**Rede**
- Security groups, NACLs, VPC endpoints, subnets públicas
- Más configurações em ELB/ALB/CloudFront

**Gestão**
- Lacunas em CloudTrail, Config, GuardDuty
- Cognito user pools, API Gateway, AppSync

### Reconhecimento

**Descoberta de credenciais**
- Variáveis de ambiente: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
- `~/.aws/credentials`, `~/.aws/config`, variáveis de ambiente de CI/CD, arquivos `.env`
- Chaves hardcoded em código-fonte, apps mobile, bundles JavaScript

**Enumeração não autenticada**

Use duas checagens separadas - elas respondem perguntas diferentes e não podem ser confundidas:

**1. Existência do bucket (o nome resolve?)**

Objetivo: descobrir se um nome de bucket existe na AWS, sem precisar de `s3:ListBucket`.
- O status HTTP de `head-bucket` ou `curl -I` é o sinal - não `aws s3 ls`.
- `403 Forbidden` → o bucket existe, mas falta acesso (privado ou conta errada).
- `404 Not Found` → o bucket não existe naquela região, ou o nome está errado.

```
aws s3api head-bucket --bucket target-bucket --no-sign-request 2>&1
curl -I https://target-bucket.s3.amazonaws.com/
```

**2. Listagem pública (o ListBucket está concedido a usuários anônimos?)**

Objetivo: confirmar que `s3:ListBucket` está concedido publicamente - achado separado e mais forte do que apenas a existência.
- Rode `aws s3 ls` só neste passo; uma listagem bem-sucedida devolve chaves/prefixos de objeto.
- Falha aqui não refuta a existência (um bucket privado continua devolvendo 403 na listagem).

```
aws s3 ls s3://target-bucket --no-sign-request
```

**Enumeração autenticada (com qualquer credencial)**
```
aws sts get-caller-identity
aws iam get-account-authorization-details 2>/dev/null
aws iam list-users
aws iam list-roles
aws iam list-attached-user-policies --user-name <user>
aws s3 ls
aws ec2 describe-instances
```

### Vulnerabilidades principais

#### Más configurações de S3

- Buckets públicos de leitura/escrita (ACL `public-read`, policy `"Principal":"*"`)
- Concessões ao grupo AuthenticatedUsers (`http://acs.amazonaws.com/groups/global/AuthenticatedUsers`)
- ListBucket habilitado publicamente → enumeração de chaves de objeto
- Chaves de objeto sensíveis adivinháveis: `backup/`, `db/`, `.env`, `config/`, `logs/`

**Teste:**
```
aws s3 ls s3://BUCKET --no-sign-request
aws s3 cp s3://BUCKET/sensitive-file . --no-sign-request
curl https://BUCKET.s3.amazonaws.com/
```

#### Escalação de privilégio em IAM

Caminhos de escalação comuns (confirme com `aws iam simulate-principal-policy` quando possível):

| Permissão | Escalação |
|------------|------------|
| `iam:CreatePolicyVersion` | Anexar versão de policy admin a si mesmo |
| `iam:SetDefaultPolicyVersion` | Reverter para versão de policy permissiva mais antiga |
| `iam:PassRole` + `lambda:CreateFunction` | Criar Lambda com role admin e invocar |
| `iam:PassRole` + `ec2:RunInstances` | Subir EC2 com instance profile |
| `sts:AssumeRole` em role sobreprivilegiada | Pivô cross-account ou na mesma conta |
| `iam:UpdateAssumeRolePolicy` | Inserir a si mesmo na trust policy de role privilegiada |
| `iam:AttachUserPolicy` / `PutUserPolicy` | Autoconceder admin |

**Teste:**
```
aws iam list-attached-user-policies --user-name $(aws sts get-caller-identity --query Arn --output text | cut -d/ -f2)
aws iam simulate-principal-policy --policy-source-arn <arn> --action-names iam:CreateAccessKey --resource-arns "*"
```

#### Abuso de metadata de instância

**IMDSv1 (sem token)**
```
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
curl http://169.254.169.254/latest/user-data
```

**Contextos de bypass do IMDSv2**
- SSRF com injeção de header quando o servidor repassa `X-aws-ec2-metadata-token`
- Sidecars de container sem enforcement de hop limit
- Proxies mal configurados permitindo acesso link-local

#### Exposição de snapshots e backups

- Snapshots EBS/RDS públicos: `aws ec2 describe-snapshots --restorable-by-user-names all`
- AMIs com permissão de launch `Public` contendo segredos ou chaves
- Backup vaults cross-account sem isolamento adequado

#### Lambda e serverless

- Roles de execução sobreprivilegiadas (`AdministratorAccess` na role da Lambda)
- Variáveis de ambiente contendo segredos (visíveis via `lambda:GetFunctionConfiguration`)
- Function URLs ou API Gateway sem autenticação
- Event source mappings disparando com eventos controlados pelo atacante

#### Más configurações de Cognito

- Autocadastro habilitado com associação a grupo default elevado
- Ausência de app client secret em fluxos confidenciais
- Permissões de escrita em atributos custom permitindo campos de privilégio (`custom:role`, `custom:admin`)
- Claims custom do ID token confiados pelo backend sem verificação

#### KMS e segredos

- Key policies do KMS permitindo `Principal: *` ou contas amplas demais
- Segredos no Secrets Manager legíveis por roles não previstas
- Parâmetros SSM sob `/` com `GetParameter` para chamadores não autenticados ou de baixo privilégio

### Técnicas avançadas

**Assunção de role cross-account**
- Achar roles que confiam em `*` ou em contas externas de forma ampla
- Confused deputy: serviço assume role sem validação de external ID

**Exposição de origin no CloudFront**
- Origin apontando direto para website S3 ou ALB, furando o WAF
- Má configuração de signed URL/cookie permitindo acesso a objetos

**Lacunas em policy baseada em recurso**
- Bucket policy S3 permitindo `s3:GetObject` para principals não previstos
- Resource policy de Lambda com `Principal: *` e condition keys fracas

### Metodologia de teste

1. **Descobrir credenciais** - Chaves em código, env, metadata ou SSRF
2. **Identificar o principal** - `get-caller-identity`, mapear permissões efetivas
3. **Enumerar recursos** - S3, EC2, IAM, Lambda dentro dos limites da policy
4. **Caminhos de escalação** - Rodar o checklist de escalação contra as policies anexadas
5. **Exposição de dados** - Buckets públicos, snapshots, segredos, scripts de user-data
6. **Persistência** - Novas access keys, roles de backdoor, triggers Lambda (só no escopo autorizado)

### Validação

1. Demonstrar leitura/escrita não autorizada de objetos S3 ou snapshots com evidência (chaves de objeto, ETags)
2. Mostrar escalação IAM de baixo privilégio para privilégio maior com as chamadas de API exatas e as permissões resultantes
3. Provar o caminho de roubo de credenciais via metadata (SSRF ou IMDS) com o escopo da credencial temporária tarjado
4. Documentar o ARN do recurso, o statement da policy e a causa raiz da má configuração
5. Confirmar que a correção bloquearia a combinação específica de principal/ação/recurso

### Falsos positivos

- Bucket de assets estáticos intencionalmente público, sem chaves sensíveis
- `s3:ListBucket` somente leitura em bucket de marketing vazio
- Endpoint de metadata inalcançável a partir do contexto testado (sem SSRF, IMDSv2 forçado com hop limit)
- Escalação simulada bloqueada por permission boundary ou SCP
- 403 no S3 que indica existência mas não conteúdo legível (ainda vale anotar para recon, não é vazamento de dados)

### Impacto

- Exfiltração massiva de dados de S3/RDS/snapshots
- Comprometimento total da conta ou da organização via escalação IAM
- Acesso persistente de backdoor por novas chaves ou roles
- Exposição regulatória (PII/PCI em buckets públicos sem criptografia)

### Dicas práticas

1. Rode sempre `get-caller-identity` primeiro para saber seu principal efetivo
2. Distinga 403 de 404 no S3 - os dois são úteis e significam coisas diferentes
3. A partir da metadata, verifique a role do instance profile, não só credenciais de usuário
4. Revise trust policies nas roles, não apenas permission policies
5. Combine com subdomain takeover - nomes de bucket S3 pendurados em CNAMEs de DNS

### Ferramentas

Prefira CLIs leves em credencial e de instalação única. O sandbox tem `awscli`/`python`/`pipx`/`go` e egress de build.

- **awscli** - a ferramenta primária de enumeração (usada ao longo desta skill). Comece sempre com `aws sts get-caller-identity`.
- **enumerate-iam** (andresriancho) - script minúsculo que força bruta quais chamadas de API um conjunto de chaves consegue fazer quando você não pode ler a própria policy:
  ```
  git clone https://github.com/andresriancho/enumerate-iam && cd enumerate-iam
  pip install -r requirements.txt
  python enumerate-iam.py --access-key AKIA... --secret-key ...
  ```
- **cloudsplaining** (Salesforce) - análise offline de risco de policy IAM; encontra escalação de privilégio/exposição de recurso no JSON de auth-details:
  ```
  pipx install cloudsplaining
  aws iam get-account-authorization-details > auth.json
  cloudsplaining scan --input-file auth.json
  ```
- **CloudFox** (BishopFox) - binário Go único para inventário pós-comprometimento rápido e para expor "o que eu consigo fazer daqui": `cloudfox aws --profile <profile> all-checks`
- **Pacu** (Rhino Security Labs) - o framework padrão de exploração AWS; mais pesado, mas o módulo `iam__privesc_scan` automatiza a tabela de escalação acima. Use para uma sessão de exploração completa (`run iam__enum_permissions`, depois `run iam__privesc_scan`).

### Resumo

Segurança em AWS exige IAM de menor privilégio, caminhos de dados públicos bloqueados, IMDSv2 com hop limits e policies de recurso apertadas. Enumere a partir de qualquer credencial encontrada - até acesso somente leitura costuma revelar cadeias de escalação.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
