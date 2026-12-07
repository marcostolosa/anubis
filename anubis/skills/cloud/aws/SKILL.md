---
name: aws
description: Avaliação de AWS - IAM frouxo, S3 exposto, abuso do endpoint de metadata de instância e trilhas de escalonamento de privilégio, enumerando a partir de qualquer credencial que caia na sua mão
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Segurança em Nuvem AWS

> Uso autorizado e nada além disso. O que está aqui só vale para o que o escopo/RoE
> carregado em ``anubis.guard`` permite. Caiu num recurso ou conta fora de escopo? Para
> na hora.

## Quando usar
Puxe esta skill em qualquer trabalho que toque AWS: IAM frouxo, S3 aberto, metadata abusável e escalonamento de privilégio. Vale tanto para bater direto na API com uma credencial em mãos quanto para enumerar depois de já ter caído dentro de um workload EC2, Lambda ou container. Sem credencial nenhuma ainda? Comece pela fase de recon. Já tem shell num workload? Vá direto para metadata e enumeração autenticada.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); confirme que o
  alvo está in-scope antes de disparar o primeiro comando, porque conta e recurso AWS são
  fáceis de trocar e um ARN de conta errada te tira do escopo sem avisar.
- Sandbox de pé; proxy de evidência rodando sempre que houver tráfego HTTP para gravar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``), ciente de
  que enumeração IAM e varredura de instância deixam rastro no CloudTrail.

## Procedimento
Em AWS, má configuração raramente aparece sozinha: a mesma brecha costuma destravar, de uma vez só, acesso a credencial, a dado e a movimento lateral. Quando o caminho até a metadata passar por SSRF na aplicação, encadeie com a skill ssrf em vez de assumir acesso direto.

### Superfície de ataque

**Identidade**
- Usuários, roles, grupos e policies IAM (inline e gerenciadas)
- Access keys, session tokens, federação SSO/SAML
- Roles cross-account, trust policies, permission boundaries

**Armazenamento e dados**
- Buckets S3, objetos, bucket policies, ACLs, Block Public Access
- Snapshots EBS, snapshots RDS, AMIs compartilhadas publicamente
- Secrets Manager, SSM Parameter Store, chaves KMS

**Compute**
- Instâncias EC2, funções Lambda, tasks ECS/EKS
- Metadata de instância (IMDSv1/v2) em `169.254.169.254`
- User data, launch templates, AMIs

**Rede**
- Security groups, NACLs, VPC endpoints, subnets públicas
- Má configuração em ELB/ALB/CloudFront

**Gestão**
- Lacunas em CloudTrail, Config, GuardDuty
- Cognito user pools, API Gateway, AppSync

### Reconhecimento

**Onde a credencial costuma estar**
- Variável de ambiente: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` e, para sessão temporária, `AWS_SESSION_TOKEN`
- Arquivos `~/.aws/credentials` e `~/.aws/config`, variável de pipeline de CI/CD, arquivo `.env` esquecido
- Chave cravada no código, embutida em app mobile ou vazada em bundle JavaScript servido ao browser

**Enumeração não autenticada**

São duas checagens separadas, que respondem a perguntas diferentes e não podem ser confundidas uma com a outra:

**1. Existência do bucket (o nome resolve?)**

O que você quer saber: se aquele nome existe na AWS, sem depender de `s3:ListBucket`.
- O sinal está no status HTTP do `head-bucket` ou do `curl -I`, nunca na saída do `aws s3 ls`.
- `403 Forbidden` → o bucket existe, só que você não tem acesso (é privado ou está em outra conta).
- `404 Not Found` → não existe naquela região, ou você errou o nome.

```
aws s3api head-bucket --bucket target-bucket --no-sign-request 2>&1
curl -I https://target-bucket.s3.amazonaws.com/
```

**2. Listagem pública (o ListBucket está aberto a anônimos?)**

O que você quer provar: que `s3:ListBucket` está liberado para anônimo - achado à parte e bem mais forte do que a simples existência do nome.
- É aqui, e só aqui, que entra o `aws s3 ls`; uma listagem que dá certo devolve as chaves e prefixos dos objetos.
- Falhar nesta checagem não derruba a existência do bucket: um bucket privado continua respondendo 403 na listagem, e isso é esperado.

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

#### S3 mal configurado

- Bucket com leitura ou escrita pública (ACL `public-read`, ou policy com `"Principal":"*"`)
- Concessão ao grupo AuthenticatedUsers (`http://acs.amazonaws.com/groups/global/AuthenticatedUsers`), que libera qualquer conta AWS autenticada, não só a do dono
- ListBucket público, que abre a enumeração de todas as chaves de objeto
- Chave de objeto sensível e fácil de adivinhar: prefixo `backup/`, `db/`, `.env`, `config/`, `logs/`

**Teste:**
```
aws s3 ls s3://BUCKET --no-sign-request
aws s3 cp s3://BUCKET/sensitive-file . --no-sign-request
curl https://BUCKET.s3.amazonaws.com/
```

#### Escalação de privilégio em IAM

As trilhas abaixo são as de sempre; sempre que der, confirme cada uma com `aws iam simulate-principal-policy` antes de cravar que o principal consegue executá-la, porque boundary e SCP podem barrar mesmo com a permissão presente:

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

**Onde o IMDSv2 ainda cai**

O IMDSv2 exige um token PUT antes do GET, então o GET direto do IMDSv1 para de funcionar. Mas o esquema continua furável nestes contextos:
- SSRF capaz de injetar header, quando o servidor repassa o `X-aws-ec2-metadata-token` adiante
- Sidecar de container sem enforcement de hop limit (o default `1` não impede o pod de alcançar o host)
- Proxy mal configurado deixando passar requisição para o endereço link-local `169.254.169.254`

#### Snapshots e backups expostos

- Snapshot EBS/RDS marcado como público, que você lista com `aws ec2 describe-snapshots --restorable-by-user-names all` e depois restaura na sua própria conta para ler o disco
- AMI com launch permission `Public` carregando segredo ou chave dentro da imagem
- Backup vault cross-account sem isolamento decente entre as contas

#### Lambda e serverless

- Execution role com privilégio demais (chegam a pôr `AdministratorAccess` na role da função)
- Segredo guardado em variável de ambiente, que vaza inteiro por `lambda:GetFunctionConfiguration`
- Function URL ou API Gateway na frente, sem nenhuma autenticação
- Event source mapping que dispara a função com evento que o atacante controla

#### Cognito mal configurado

- Autocadastro ligado e caindo direto num grupo default com privilégio alto
- Fluxo confidencial rodando sem app client secret, quando deveria exigir um
- Atributo custom gravável permitindo setar campo de privilégio (`custom:role`, `custom:admin`) no próprio usuário
- Claim custom do ID token que o backend aceita sem verificar, dando pra forjar papel

#### KMS e segredos

- Key policy do KMS com `Principal: *` ou abrindo para contas amplas demais
- Segredo no Secrets Manager que uma role não prevista consegue ler
- Parâmetro SSM na raiz `/` com `GetParameter` liberado a chamador anônimo ou de baixo privilégio

### Técnicas avançadas

**Assunção de role cross-account**
- Role cuja trust policy confia em `*` ou em conta externa de forma ampla demais
- Confused deputy: um serviço assume a role sem validar o external ID, e você se passa por ele

**Origin exposto no CloudFront**
- Origin apontando direto para o website S3 ou o ALB, deixando você furar o WAF indo direto na origem
- Signed URL ou signed cookie mal configurado, soltando acesso a objeto que deveria ser restrito

**Buraco em policy baseada em recurso**
- Bucket policy de S3 liberando `s3:GetObject` para principal que não deveria ter
- Resource policy de Lambda com `Principal: *` e condition key fraca, que não segura nada

### Metodologia de teste

1. **Achar credencial** - varra código, variável de ambiente, metadata e SSRF até sair uma chave ou um token de sessão
2. **Identificar o principal** - rode `get-caller-identity` e descubra as permissões efetivas de quem você é
3. **Enumerar recursos** - percorra S3, EC2, IAM e Lambda dentro do que a policy deixa ver
4. **Caminhos de escalação** - passe o checklist da tabela por cada policy anexada ao principal
5. **Exposição de dados** - bucket público, snapshot restaurável, segredo e script de user-data
6. **Persistência** - nova access key, role de backdoor, trigger de Lambda, e só quando o escopo autorizar esse tipo de ação

### Validação

1. Leitura ou escrita de objeto S3/snapshot sem autorização, comprovada com evidência concreta: chave de objeto, ETag
2. Escalonamento IAM saindo de baixo privilégio para alto, com as chamadas de API exatas e a permissão que você passou a ter
3. Roubo de credencial pela metadata (SSRF ou IMDS), com o escopo da credencial temporária registrado e tarjado
4. ARN do recurso, statement da policy e a causa raiz da má configuração, tudo documentado
5. Fechamento do ciclo: mostre que a correção proposta barraria a combinação exata de principal, ação e recurso

### Falsos positivos

- Bucket de assets estáticos público de propósito, sem nenhuma chave sensível dentro
- `s3:ListBucket` somente leitura num bucket de marketing vazio, sem objeto que valha nada
- Metadata que você não alcança do contexto em teste (não há SSRF, e o IMDSv2 está forçado com hop limit)
- Escalonamento que a simulação até mostra, mas que uma permission boundary ou um SCP barram na prática
- 403 no S3, que prova existência e não conteúdo legível; vale anotar para recon, não conta como vazamento

### Impacto

- Exfiltração em massa de dado vindo de S3, RDS ou snapshot
- Tomada completa da conta ou da organização inteira por escalonamento IAM
- Acesso persistente de backdoor, via nova chave de acesso ou role plantada
- Exposição regulatória: PII/PCI em bucket público e sem criptografia

### Dicas práticas

1. `get-caller-identity` é sempre o primeiro comando: sem saber quem você é, não dá para planejar o resto
2. Separe 403 de 404 no S3 - os dois servem, e cada um conta uma história diferente
3. Na metadata, olhe a role do instance profile, não só a credencial de usuário; é ali que mora o privilégio herdado do workload
4. Leia as trust policies das roles, não apenas as permission policies: quem pode assumir a role importa tanto quanto o que a role faz
5. Encadeie com subdomain takeover - nome de bucket S3 abandonado e ainda pendurado num CNAME de DNS é entrada fácil

### Ferramentas

Dê preferência a CLI que consome pouca credencial e instala de uma vez. O sandbox já traz `awscli`/`python`/`pipx`/`go` e tem egress de build liberado.

- **awscli** - sua ferramenta principal de enumeração, usada do começo ao fim desta skill. O primeiro comando é sempre `aws sts get-caller-identity`.
- **enumerate-iam** (andresriancho) - scriptzinho que descobre, na força bruta, quais chamadas de API um par de chaves consegue fazer quando você nem consegue ler a própria policy:
  ```
  git clone https://github.com/andresriancho/enumerate-iam && cd enumerate-iam
  pip install -r requirements.txt
  python enumerate-iam.py --access-key AKIA... --secret-key ...
  ```
- **cloudsplaining** (Salesforce) - análise offline de risco de policy IAM; varre o JSON de auth-details atrás de escalonamento de privilégio e exposição de recurso, sem bater de volta na API:
  ```
  pipx install cloudsplaining
  aws iam get-account-authorization-details > auth.json
  cloudsplaining scan --input-file auth.json
  ```
- **CloudFox** (BishopFox) - binário Go unico, feito para inventário rápido pós-comprometimento e para responder a pergunta "o que eu consigo fazer a partir daqui": `cloudfox aws --profile <profile> all-checks`
- **Pacu** (Rhino Security Labs) - o framework de exploração AWS de referência; é mais pesado, mas o módulo `iam__privesc_scan` automatiza exatamente a tabela de escalonamento acima. Use numa sessão completa: rode `run iam__enum_permissions` e, em seguida, `run iam__privesc_scan`.

### Resumo

Do lado defensivo, AWS seguro é IAM de menor privilégio, caminho de dado público fechado, IMDSv2 com hop limit e resource policy apertada. Do lado ofensivo, a regra é enumerar a partir de qualquer credencial que aparecer: mesmo acesso somente leitura quase sempre revela uma cadeia de escalonamento pronta para puxar.

## Evidência a capturar
- Requisição e resposta HTTP na íntegra (o par request/response gravado pelo proxy),
- PoC mínimo que roda de ponta a ponta, com o passo a passo exato de reprodução,
- Resultado observado que prova o impacto: dado vazado, código executado ou controle contornado.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``), cada um com severidade, CVSS, classificação OWASP e a evidência vinculada.
