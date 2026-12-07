---
name: azure
description: Avaliação de Microsoft Azure e Entra - RBAC, PIM, Conditional Access, service principals, managed identities, SAS de Storage, Key Vault e as trilhas de privilégio que cruzam os dois planos de controle
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Segurança em Azure e Microsoft Entra

> Uso autorizado e nada além disso. O que está aqui só vale para o que o escopo/RoE
> carregado em ``anubis.guard`` permite. Caiu num tenant, subscription ou recurso fora de
> escopo? Para na hora.

## Quando usar
Puxe esta skill em avaliação de tenant Azure/Entra: identidade, RBAC, PIM, Conditional Access, service principals, managed identities, acesso delegado a Storage, Key Vault, controle de workload e escalonamento que salta de um plano de controle para o outro.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); confirme que o
  alvo está in-scope antes do primeiro comando, lembrando que em Azure o escopo pode estar
  em qualquer nível (management group, subscription, resource group, recurso) e é fácil
  derrapar para fora.
- Sandbox de pé; proxy de evidência rodando sempre que houver tráfego HTTP para gravar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``), ciente de
  que consulta a Graph e a ARM aparece em Entra audit log e Azure Activity.

## Procedimento
Azure tem dois planos de controle que se conectam mas não se confundem, e o erro mais caro do assessment é tratar os dois como se fossem um:

- **Microsoft Entra ID** (o antigo Azure AD): identidade do tenant, ou seja, usuário, grupo, aplicação, service principal, role de diretório, autenticação e Conditional Access.
- **Azure Resource Manager (ARM):** management group, subscription, resource group, recurso, RBAC do Azure, managed identity e os planos de controle e de dados de cada serviço.

Role de diretório do Entra não é a mesma coisa que role de recurso do Azure. Um principal pode ser inofensivo num plano e dono do pedaço no outro, e é justamente na fronteira entre os dois que mora a maioria das trilhas de escalonamento.

### Escopo e linha de base de identidade

Anote tudo isto antes de testar qualquer coisa: ID do tenant, ambiente de nuvem, management group, subscription e diretório no escopo; object ID e home tenant do principal atual; role de diretório direta e a derivada de grupo; atribuição de role do Azure, com escopo, herança, condição e deny assignment; método de autenticação, audience do token, resultado do Conditional Access e estado de ativação do PIM; e a divisão entre teste e produção, mais qualquer contexto cross-tenant ou B2B.

Comece pelo que a CLI entrega de contexto nativo:

```bash
az cloud show --output json
az account show --output json
az account list --all --refresh --output json
az account management-group list --no-register --output json
az ad signed-in-user show --output json
az role assignment list --subscription <subscription-id> --all --include-inherited --output json
az role assignment list --subscription <subscription-id> --assignee <user-object-id> --all --include-inherited --include-groups --output json
az role definition list --subscription <subscription-id> --output json
```

Se você está como service principal, o `az ad signed-in-user show` não serve; resolva de forma explícita qual é o objeto de client/service principal corrente a partir do contexto de credencial que você revisou. O `--all` continua preso à subscription selecionada, e o `--include-groups` depende do Microsoft Graph e ainda assim pode deixar escapar caminho aninhado ou derivado de workload. Refaça o inventário por tenant, por raiz de management group e por subscription no escopo, e nunca deduza identidade só pelo display name.

### RBAC do Azure

Uma atribuição de role do Azure é a soma de três peças: um security principal, uma definição de role e um escopo. A herança de escopo desce em cascata: management group -> subscription -> resource group -> recurso.

#### Revisão

- Enumere separadamente as atribuições direta, derivada de grupo, herdada, elegível e ativa; são origens diferentes e misturar atrapalha a análise.
- Abra os campos `Actions`, `NotActions`, `DataActions` e `NotDataActions` de toda role custom; o nome da role não garante nada sobre o que ela realmente faz.
- Olhe condição de atribuição/ABAC, deny assignment, herança de management group e principal cross-tenant.
- Marque onde há escopo amplo para Owner, Contributor, User Access Administrator, Role Based Access Control Administrator e equivalente custom.
- Levante quem tem escrita sobre atribuição de role, definição de role, policy, lock, deployment, managed identity, credencial ou configuração de compute.
- Separe permissão de plano de controle ARM de permissão de plano de dados do serviço. Um Contributor sobre o recurso ainda chega ao dado dele por código/config ou por managed identity, mesmo sem data action direta.

#### Caminhos de alto valor entre planos

- Global Administrator ativo no Entra consegue saltar para o Azure com `Microsoft.Authorization/elevateAccess/action`, ganhando User Access Administrator no escopo raiz `/`. Essa atribuição de raiz costuma sobreviver à desativação do PIM e só sai quando alguém a remove na mão.
- `Microsoft.Authorization/roleAssignments/write` ou autoridade equivalente de gestão de role → você concede a si mesmo uma role mais forte num escopo que já alcança.
- Mexer em VM, extensão de VM, Function App, App Service, Container App, runbook de Automation, deployment script, Logic App ou workload do tipo → você passa a executar no contexto de identidade e de rede daquele workload.
- Anexar ou trocar uma managed identity user-assigned, somado ao caminho de escrita no recurso host e à `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` → você herda toda a permissão Azure downstream daquela identidade.
- Alterar credencial de identidade federada, credencial de app, certificado ou owner → você passa a se fazer de um service principal/app.
- Ler saída de deployment, app setting, variável de runbook, storage, snapshot, disco, backup ou diagnostic setting → você recupera credencial ou dado sensível.
- Direito amplo de policy/deployment num escopo pai → você afeta muito recurso filho de uma vez, mesmo quando cada atribuição individual parece estreita.

Modele cada caminho com principal, ação, recurso, escopo, condição e permissão efetiva, tudo exato. Confira Azure Policy e deny assignment antes de chamar de explorável um caminho que só existe na teoria.

### Privileged Identity Management (PIM)

O [Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) entrega ativação por tempo e por aprovação para acesso privilegiado, e governa role do Entra, role de recurso do Azure e PIM for Groups.

Os termos do PIM, que você precisa separar na cabeça:

- **eligible:** o principal tem que ativar antes de usar a role
- **active:** o principal usa a role direto, sem ativar
- **permanent/time-bound:** por quanto tempo a elegibilidade ou a atribuição vale
- **activated:** uma instância ativa agora, com prazo, criada a partir de uma elegibilidade

#### O que testar

- Atribuição ativa permanente onde o desenho previa acesso elegível/JIT.
- Elegibilidade permanente sem access review, sem expiração e sem justificativa de negócio.
- Role que ativa sem exigir MFA, aprovação, justificativa, notificação ou duração curta.
- Aprovador que aprova a si mesmo de forma indireta, sem separação de funções, ou que nem é mais dono do sistema.
- Elegibilidade por grupo cujo ownership ou membership um principal de menor privilégio consegue mudar.
- PIM for Groups em grupo que carrega role, onde um principal de menor privilégio mexe em ownership, membership ou controle de ativação.
- Configuração de PIM aplicada numa role privilegiada mas esquecida numa role custom equivalente.
- PIM de role de diretório bem configurado enquanto a role de recurso Azure equivalente segue permanentemente ativa, ou o contrário.
- Acesso permanente de service principal/workload. RBAC do Azure elegível via PIM é um controle pensado para usuário humano; service principal e managed identity ficam como atribuição ativa permanente ou com prazo, não como ativação elegível de estilo humano.
- Sessão de ativação que continua útil depois da janela prevista, por token em cache, sessão ativa, job delegado ou credencial downstream.
- Cobertura de auditoria e alerta para atribuição, ativação, aprovação, renovação, extensão e mudança de configuração de role.

Tendo leitura suficiente no Microsoft Graph, compare as instâncias de agendamento que estão valendo agora:

```bash
az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal,roleDefinition'

az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition'
```

Esses endpoints cobrem o agendamento de role do Entra. Siga o `@odata.nextLink` até o fim e anote a permissão Graph ou a role delegada exata que você usou, porque token fraco subenumera calado e você nem percebe. O PIM de role de recurso do Azure aparece pelos recursos `Microsoft.Authorization` de role eligibility/assignment schedule no ARM; mantenha os dois inventários em separado:

```bash
az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&\$filter=atScope()"

az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&\$filter=atScope()"
```

Aqui também siga o `nextLink` até acabar. Para inventariar role de diretório do Entra, o leitor revisado em geral precisa de `RoleEligibilitySchedule.Read.Directory` e `RoleAssignmentSchedule.Read.Directory`, ou de um conjunto equivalente de permissão delegada de role/aplicação.

### Conditional Access e autenticação

O [Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview) é o motor de política orientado a identidade do Entra, avaliado depois do primeiro fator de autenticação.

Reveja:

- policy em on/off/report-only e a cobertura sobre usuário, grupo, role, aplicação, authentication context e workload identity
- exclusão para conta break-glass, admin, service account, convidado, localização, dispositivo ou aplicação
- superfície de admin e de gestão rodando sem MFA resistente a phishing ou sem authentication strength à altura
- autenticação legada e fluxo não interativo que escapam da policy que se pretendia aplicar
- device compliance/join trust, named location, risco de sign-in/usuário, tempo de vida de sessão, continuous access evaluation e token protection, onde estiverem em uso
- buraco de policy por grupo aninhado, comportamento de guest/home tenant, service principal, managed identity ou caminho de concessão específico de aplicação
- se a exclusão de acesso de emergência é de escopo estreito, monitorada, protegida por credencial e de fato exercitada

Para workload identity, o Conditional Access cobre muito pouco: dá para controlar service principal single-tenant de propriedade do tenant e visado diretamente, mas managed identity, service principal da Microsoft, a maior parte dos SP de SaaS de terceiro e registro de app multitenant não herdam a semântica de MFA humana. Mire o objeto de service principal da enterprise application, não só o app registration, e confirme o controle no momento da emissão do token.

Use o log de sign-in e o resultado do Conditional Access para separar o que simplesmente não foi aplicado do que é falha de policy. Avaliação em report-only sinaliza um controle que se pretende ligar depois, não enforcement de verdade.

### Aplicações, service principals e workload identity

O app registration é a definição da aplicação no nível do tenant; o service principal é o security principal local que representa uma instância daquela aplicação dentro de um tenant.

Inventarie:

- owner do objeto de aplicação e owner do service principal, cada um em separado
- permissão delegada contra permissão de aplicação, e o admin consent de cada uma
- client secret e certificado, com expiração, credencial obsoleta e o direito de adicionar credencial nova
- credencial de identidade federada: issuer, subject, audience, claim de repository/branch/environment
- aplicação multitenant, publisher verification, concessão de consent e config de acesso cross-tenant
- atribuição de role do service principal, no Entra e no Azure
- conexão de automação/CI e se identidade de teste chega até produção

Mantenha separada a autoridade sobre o objeto de aplicação e a autoridade sobre o service principal. Ownership da aplicação e `Application.ReadWrite.*` permitem adicionar owner, client secret, certificado ou credencial federada no objeto de app; ownership do service principal e `ServicePrincipal.ReadWrite.*` governam a instância da enterprise application. Admin consent é um plano de controle à parte da gestão de credencial. Rastreie também ownership e membership de grupo quando um grupo que carrega role concede acesso a app, vault, RBAC do Azure ou role do Entra. Metadata de um segredo prova idade e expiração, nunca que o valor dele é recuperável.

#### Managed identities

Managed identity tira a credencial guardada da equação, mas a autoridade continua lá:

- **system-assigned:** ciclo de vida colado a um recurso Azure
- **user-assigned:** recurso independente, que pode ser atribuído a vários workloads

Enumere os anexos de identidade e as atribuições de role downstream. Veja quem pode anexar ou desanexar a identidade, quem executa ou faz deploy de código no workload host, quem alcança o endpoint de metadata/token dele e quem reutiliza uma identidade user-assigned entre ambientes. Trate controle de workload como controle de identidade em potencial.

### Storage e SAS

Uma Shared Access Signature (SAS) delega acesso ao Azure Storage por meio de uma URI assinada. Reveja:

- o tipo de SAS: user delegation, service ou account SAS
- serviço e tipo de recurso, permissão, início/expiração, protocolo, restrição de IP e stored access policy
- token de longa duração largado em código, log de CI, ticket, histórico de browser, app setting ou URL pública
- uso de account key, autoridade `listKeys` e se dá para rotacionar a chave
- acesso público a container/blob, listagem anônima, network rule, private endpoint e exceção de trusted service
- RBAC de storage e se algum principal gera user delegation key ou lista account key

A Microsoft recomenda user delegation SAS onde for suportado, porque ela é protegida por credencial Entra em vez da account key. A user delegation key e o valor da SAS são limitados em tempo e em usuário; o valor de service/account SAS deriva da account key, e só o service SAS se amarra a stored access policy. A user delegation SAS é restrita a Blob/Data Lake e vale no máximo sete dias por delegation key. SAS é credencial bearer: quem tem o token pode bastar, mesmo que o portador não tenha nenhuma atribuição de role Azure visível.

Valide cada token contra as restrições assinadas dele de permissão, recurso e tempo. SAS tarjada ou já expirada encontrada em código não é acesso não autorizado atual, não trate como se fosse.

### Key Vault, segredos e certificados

- Descubra se o vault está em RBAC do Azure ou em access policy legada. O modelo ativo é ditado pelo `enableRbacAuthorization`; no modo RBAC, a avaliação de access policy deixa de valer para acesso ao plano de dados.
- Enumere quem lê segredo, chave e certificado; quem muda o acesso; e quem controla workload cuja identidade lê o vault.
- Reveja acesso de rede público, firewall/private endpoint, soft delete, purge protection, logging, expiração de segredo e rotação.
- Separe operação de chave (sign/decrypt/wrap) de export de chave e de leitura do valor do segredo; são capacidades distintas.
- Procure vault reference copiada para app setting sem o isolamento de identidade equivalente por trás.
- Teste backup/restore e permissão cross-subscription quando estiverem no escopo.

Autoridade de escrita sobre access policy legada no recurso do vault ainda vira autoconcessão no modo access-policy. No modo RBAC, o achado equivalente depende de `DataActions` ou de controle de atribuição de role, não de mutação de access policy legada.

### Ações equivalentes a credencial

Trate cada item abaixo como autoridade equivalente, ou quase equivalente, a ter a credencial na mão, desde que o escopo downstream bata:

| Superfície | Ação ou estado | Por que importa |
|---|---|---|
| RBAC do Azure | `Microsoft.Authorization/roleAssignments/write` | concede nova autoridade diretamente |
| Escopo raiz | `Microsoft.Authorization/elevateAccess/action` | liga o Global Administrator do Entra ao acesso raiz do Azure |
| Managed identity | escrita de config no host mais `.../userAssignedIdentities/assign/action` | anexa identidade mais forte a código controlado pelo atacante |
| Objeto de app | adicionar secret/cert/credencial federada ou owner | permite representar a aplicação |
| Service principal | adicionar credencial/owner ou modificar federação | permite representar a enterprise app |
| Storage | `listKeys` ou divulgação de account key | habilita service/account SAS e acesso amplo à conta |
| Storage | `generateUserDelegationKey` com direitos de dados correspondentes | habilita emissão de user delegation SAS |
| Key Vault | leitura de valor de segredo, sign/decrypt/wrap de chave ou caminho de autoconcessão | concede acesso equivalente mesmo sem export |

### Compute, rede e serviços de dados

- Extensão de VM, Run Command, serial console, disco/snapshot, imagem, custom script e boot diagnostics
- Deployment slot de App Service/Functions, publishing credential, SCM/Kudu, app setting, mount de storage e managed identity
- Plano de controle/RBAC do AKS, federação de workload identity, kubeconfig, direito sobre node/resource group e alcance da API privada
- Variável de ambiente de Container Apps/ACI, registry, identidade, revisão e superfície de exec
- Automation account/runbook, Logic App/connector, linked service do Data Factory, deployment script e conexão de DevOps/serviço
- NSG, route table, IP público, load balancer, private endpoint, DNS, peering, Bastion, firewall e JIT VM access
- Autorização de plano de dados de SQL, Cosmos DB, Storage, Service Bus, Event Hubs e dos demais serviços

Mapeie se um principal sem acesso direto a dado consegue reconfigurar rede, identidade, código, diagnóstico, export, backup ou deployment e, por esse desvio, chegar à mesma capacidade.

### Metodologia de teste

1. **Fixar o contexto** - tenant, subscription, nuvem, principal, audience do token e estado de PIM ativo.
2. **Inventariar os dois planos de role** - role de diretório do Entra e role de recurso do Azure, com grupo, escopo, herança, condição, estado elegível/ativo e definição custom.
3. **Mapear os objetos de identidade** - aplicação, service principal, managed identity, owner, credencial, federação e consent.
4. **Revisar os portões de policy** - Conditional Access, método de autenticação, config de PIM, Azure Policy, deny assignment e restrição de rede.
5. **Enumerar workload e dado** - onde mexer no plano de controle rende execução de código, uso de identidade, segredo, backup ou acesso ao plano de dados.
6. **Montar os caminhos de acesso efetivo** - principal -> permissão -> mudança de recurso/identidade -> privilégio ou dado downstream.
7. **Cruzar os logs** - sign-in/audit do Entra, PIM, Azure Activity, log de recurso e alerta de Defender/Sentinel onde existir.
8. **Reavaliar as fronteiras** - guest/home tenant, herança de management group, teste/produção, ownership de grupo e workload identity.

### Validação

Por achado, inclua:

1. tenant e subscription, mais os IDs exatos de principal e objeto
2. origem da atribuição, definição de role, escopo, herança, condição e estado de PIM
3. o resultado de Conditional Access/autenticação que importa para o caso
4. a ação Azure/Graph exata e o recurso alvo
5. a permissão efetiva ou o caminho entre planos, demonstrado de fato
6. os pré-requisitos de policy, deny, rede, licenciamento ou configuração
7. evidência de audit/sign-in/activity e a correção aplicada no plano de controle certo

### Falsos positivos comuns

- Nome de role que parece privilegiado, mas `Actions`/`DataActions` custom, condição, escopo ou deny assignment barram a ação alegada.
- Contributor reportado como capaz de atribuir role sem ter `roleAssignments/write` nem um caminho alternativo de workload/identidade.
- Atribuição PIM elegível descrita como se fosse acesso ativo permanente.
- Policy de Conditional Access que existe, só que em report-only, excluída ou que não se aplica ao principal/aplicação testado.
- App registration confundido com o service principal dele em outro tenant.
- Managed identity que existe, mas o testador não controla o host nem consegue token no contexto que importa.
- SAS expirada/revogada ou metadata de credencial reportada como acesso ainda utilizável.
- Supor que acesso ao ARM dá, de brinde, acesso ao plano de dados do serviço.

### Ferramentas

#### Azure CLI e Microsoft Graph

Use a Azure CLI oficial para o contexto de recurso e o `az rest` para as consultas ARM/Graph revisadas que nenhum command group expõe de forma limpa. Anote a versão de CLI e de API e as permissões que você pediu. Inventário amplo de diretório quase sempre exige permissão de aplicação no Microsoft Graph e admin consent; não receber resultado com um token fraco não prova que o objeto não existe.

#### Prowler (condicional)

O [Prowler](https://github.com/prowler-cloud/prowler) traz um conjunto mantido de checagens de configuração e compliance para Azure. Instale uma release pinada e já revisada, dentro de ambiente isolado:

```bash
python -m pip install 'prowler==<reviewed-version>'
prowler azure --az-cli-auth --subscription-ids <subscription-id>
```

Existem outros modos documentados (service principal, browser e managed identity). Use um principal de auditoria dedicado e somente leitura, com apenas a permissão de tenant/subscription que foi documentada. Fixe os IDs de subscription de forma explícita, trate o relatório como inventário sensível de ativo e identidade, pese volume e limitação de API, e nunca ligue o upload dos dados da avaliação para a nuvem sem aprovação. Achado do Prowler é pista de configuração; trace o caminho efetivo de principal, ação e recurso antes de bater o martelo de explorável.

### Resumo

Azure, no fundo, é um grafo de identidade e escopo que atravessa Entra e ARM. Teste role de diretório, RBAC do Azure, PIM, Conditional Access, service principal, managed identity, acesso delegado a storage, controle de workload e plano de dados de serviço como um sistema só, sem nunca perder de vista a qual plano de controle cada peça pertence.

## Evidência a capturar
- Requisição e resposta HTTP na íntegra (o par request/response gravado pelo proxy),
- PoC mínimo que roda de ponta a ponta, com o passo a passo exato de reprodução,
- Resultado observado que prova o impacto: dado vazado, código executado ou controle contornado.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``), cada um com severidade, CVSS, classificação OWASP e a evidência vinculada.
