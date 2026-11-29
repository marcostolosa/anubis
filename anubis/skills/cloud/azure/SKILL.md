---
name: azure
description: Teste de segurança em Microsoft Azure e Entra - RBAC, PIM, Conditional Access, service principals, managed identities, SAS de Storage, Key Vault e os caminhos de privilégio que atravessam os dois planos de controle
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Segurança em Azure e Microsoft Entra

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em avaliações de tenant Azure/Entra: identidade, RBAC, PIM, Conditional Access, service principals, managed identities, acesso delegado a Storage, Key Vault, controle de workload e escalação entre os planos de controle.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Azure tem dois planos de controle ligados, mas distintos, e o erro mais caro é tratá-los como um só:

- **Microsoft Entra ID** (antigo Azure AD): identidade do tenant, usuários, grupos, aplicações, service principals, roles de diretório, autenticação e Conditional Access.
- **Azure Resource Manager (ARM):** management groups, subscriptions, resource groups, recursos, RBAC do Azure, managed identities e os planos de controle/dados de cada serviço.

Uma role de diretório do Entra não equivale a uma role de recurso do Azure. Um principal pode ser fraco num plano e privilegiado no outro, e boa parte dos caminhos de escalação justamente cruza a fronteira entre eles.

### Escopo e linha de base de identidade

Registre antes de testar: ID do tenant, ambiente de nuvem, management groups, subscriptions e diretórios no escopo; object ID e home tenant do principal atual; roles de diretório diretas e derivadas de grupo; atribuições de role do Azure, escopo, herança, condições e deny assignments; método de autenticação, audience do token, resultado de Conditional Access e estado de ativação PIM; e a separação entre teste e produção, mais qualquer contexto cross-tenant/B2B.

Comece pelo contexto nativo da CLI:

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

Para service principal, `az ad signed-in-user show` não se aplica; resolva o objeto de client/service principal corrente de forma explícita a partir do contexto de credencial revisado. `--all` segue limitado à subscription selecionada, e `--include-groups` depende do Microsoft Graph e ainda pode perder caminho aninhado ou derivado de workload. Refaça o inventário por tenant, por raiz de management group e por subscription no escopo, e nunca infira identidade só pelo display name.

### RBAC do Azure

Uma atribuição de role do Azure junta três peças: um security principal, uma definição de role e um escopo. A herança de escopo desce de management group para subscription, para resource group, para recurso.

#### Revisão

- Enumere à parte as atribuições diretas, derivadas de grupo, herdadas, elegíveis e ativas.
- Expanda `Actions`, `NotActions`, `DataActions` e `NotDataActions` de roles custom; o nome da role não resume nada de forma confiável.
- Inspecione condições de atribuição/ABAC, deny assignments, herança de management group e principals cross-tenant.
- Identifique escopos amplos para Owner, Contributor, User Access Administrator, Role Based Access Control Administrator e equivalentes custom.
- Verifique quem pode escrever atribuições de role, definições de role, policies, locks, deployments, managed identities, credenciais ou configuração de compute.
- Separe permissão de plano de controle ARM de permissão de plano de dados do serviço. Contributor sobre um recurso ainda pode alcançar os dados dele via código/config ou via managed identity, mesmo sem data actions diretas.

#### Caminhos de alto valor entre planos

- Global Administrator ativo no Entra consegue escalar para o Azure via `Microsoft.Authorization/elevateAccess/action`, ganhando User Access Administrator no escopo raiz `/`. Essa atribuição de raiz pode persistir após a desativação do PIM até ser removida explicitamente.
- `Microsoft.Authorization/roleAssignments/write` ou autoridade equivalente de gestão de roles → conceder uma role mais forte num escopo permitido.
- Modificar VM, extensão de VM, Function App, App Service, Container App, runbook de Automation, deployment script, Logic App ou workload semelhante → executar no contexto de identidade e rede daquele workload.
- Anexar ou trocar uma managed identity user-assigned, mais o caminho de escrita no recurso host e `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` → herdar as permissões Azure downstream dela.
- Modificar credenciais de identidade federada, credenciais de app, certificados ou owners → representar um service principal/app.
- Ler saídas de deployment, app settings, variáveis de runbook, storage, snapshots, discos, backups ou diagnostic settings → recuperar credencial ou dado sensível.
- Direitos amplos de policy/deployment num escopo pai → afetar muitos recursos filhos mesmo quando as atribuições individuais parecem estreitas.

Modele cada caminho com principal, ação, recurso, escopo, condição e permissão efetiva exatos. Cheque Azure Policy e deny assignments antes de chamar um caminho teórico de explorável.

### Privileged Identity Management (PIM)

O [Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) dá ativação por tempo e por aprovação para acesso privilegiado, e pode governar roles do Entra, roles de recurso do Azure e PIM for Groups.

Termos do PIM:

- **eligible:** o principal precisa ativar antes de usar a role
- **active:** o principal usa a role sem ativar
- **permanent/time-bound:** duração da elegibilidade ou da atribuição
- **activated:** instância ativa no momento, com prazo, criada a partir da elegibilidade

#### O que testar

- Atribuições ativas permanentes onde se esperava acesso elegível/JIT.
- Elegibilidade permanente sem access review, expiração ou necessidade de negócio.
- Roles que ativam sem MFA, aprovação, justificativa, notificação ou duração curta.
- Aprovadores que aprovam a si mesmos de forma indireta, sem separação de funções, ou que nem são mais donos do sistema.
- Elegibilidade por grupo em que ownership/membership pode ser mudado por um principal de menor privilégio.
- PIM for Groups em grupos que carregam roles, onde um principal de menor privilégio altera ownership, membership ou controles de ativação.
- Configuração de PIM aplicada a uma role privilegiada mas esquecida numa role custom/equivalente.
- PIM de role de diretório configurado enquanto roles de recurso Azure equivalentes seguem permanentemente ativas, ou o inverso.
- Acesso permanente de service principal/workload. RBAC do Azure elegível via PIM é um controle centrado em usuário; service principals e managed identities ficam como atribuições ativas permanentes ou com prazo, não como ativações elegíveis de estilo humano.
- Sessões de ativação úteis além da janela prevista por tokens em cache, sessões ativas, jobs delegados ou credenciais downstream.
- Cobertura de auditoria/alerta para atribuição, ativação, aprovação, renovação, extensão e mudança de configuração de role.

Com leitura suficiente no Microsoft Graph, compare as instâncias de agendamento atuais:

```bash
az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal,roleDefinition'

az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition'
```

Esses endpoints cobrem os agendamentos de role do Entra. Siga `@odata.nextLink` e registre a permissão Graph ou a role delegada exata usada, porque token fraco subenumera em silêncio. O PIM de roles de recurso do Azure é exposto pelos recursos `Microsoft.Authorization` de role eligibility/assignment schedule no ARM; mantenha os dois inventários separados:

```bash
az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&\$filter=atScope()"

az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&\$filter=atScope()"
```

Siga o `nextLink` aqui também. Para inventário de roles de diretório do Entra, o leitor revisado costuma precisar de `RoleEligibilitySchedule.Read.Directory` e `RoleAssignmentSchedule.Read.Directory`, ou um conjunto equivalente de permissões delegadas de role/aplicação.

### Conditional Access e autenticação

O [Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview) é o motor de políticas orientado a identidade do Entra, avaliado após o primeiro fator de autenticação.

Revise:

- policies em on/off/report-only e a cobertura de usuários, grupos, roles, aplicações, authentication contexts e workload identities
- exclusões para contas break-glass, admins, service accounts, convidados, localizações, dispositivos ou aplicações
- superfícies de admin e gestão sem MFA resistente a phishing ou sem authentication strength adequada
- autenticação legada e fluxos não interativos que escapam da policy pretendida
- device compliance/join trust, named locations, risco de sign-in/usuário, tempo de vida de sessão, continuous access evaluation e token protection onde usados
- lacunas de policy por grupo aninhado, comportamento de guest/home tenant, service principals, managed identities ou caminho de concessão específico de aplicação
- se as exclusões de acesso de emergência são de escopo estreito, monitoradas, protegidas por credencial e exercitadas

Para workload identities, o Conditional Access só vale em casos limitados: service principals single-tenant de propriedade do tenant e diretamente visados podem ser controlados, mas managed identities, service principals da Microsoft, a maioria dos SP de SaaS de terceiros e registros de app multitenant não herdam a semântica de MFA humana. Mire o objeto de service principal da enterprise application, não só o app registration, e verifique o controle na emissão do token.

Use os logs de sign-in e o resultado do Conditional Access para separar não aplicação de falha de policy. Avaliação report-only é indício de controle futuro pretendido, não de enforcement.

### Aplicações, service principals e workload identity

Um app registration é a definição da aplicação no nível do tenant; um service principal é o security principal local que representa uma instância dessa aplicação num tenant.

Inventarie:

- owners de objetos de aplicação e de service principal, separadamente
- permissões delegadas versus de aplicação e admin consent
- client secrets/certificados, expiração, credenciais obsoletas e direito de adicionar credencial
- credenciais de identidade federada: issuer, subject, audience, claims de repository/branch/environment
- aplicações multitenant, publisher verification, concessões de consent e config de acesso cross-tenant
- atribuições de role do service principal no Entra e no Azure
- conexões de automação/CI e se identidades de teste alcançam produção

Mantenha separada a autoridade sobre o objeto de aplicação e a autoridade sobre o service principal. Ownership da aplicação e `Application.ReadWrite.*` podem adicionar owners, client secrets, certificados ou credenciais federadas no objeto de app; ownership do service principal e `ServicePrincipal.ReadWrite.*` governam a instância da enterprise application. Admin consent é um plano de controle à parte da gestão de credencial. Rastreie também ownership/membership de grupo quando um grupo que carrega roles concede acesso a app, vault, RBAC do Azure ou role do Entra. Metadata de um segredo prova idade/expiração, não que o valor seja recuperável.

#### Managed identities

Managed identities tiram a credencial armazenada da jogada, mas continuam carregando autoridade:

- **system-assigned:** ciclo de vida atrelado a um recurso Azure
- **user-assigned:** recurso independente, atribuível a vários workloads

Enumere anexos de identidade e atribuições de role downstream. Verifique quem pode anexar/desanexar a identidade, executar ou fazer deploy de código no workload host, acessar seu endpoint de metadata/token ou reutilizar uma identidade user-assigned entre ambientes. Trate controle de workload como potencial controle de identidade.

### Storage e SAS

Uma Shared Access Signature (SAS) delega acesso ao Azure Storage por uma URI assinada. Revise:

- tipo de SAS: user delegation, service ou account SAS
- serviços/tipos de recurso, permissões, início/expiração, protocolo, restrição de IP e stored access policy
- tokens de longa duração em código, logs de CI, tickets, histórico de browser, app settings ou URLs públicas
- uso de account key, autoridade `listKeys` e viabilidade de rotação de chave
- acesso público a container/blob, listagem anônima, network rules, private endpoints e exceções de trusted service
- RBAC de storage e se principals podem gerar user-delegation keys ou listar account keys

A Microsoft recomenda user delegation SAS onde houver suporte, por ser protegida por credencial Entra em vez da account key. User delegation keys e valores de SAS são limitados no tempo e no usuário; valores de service/account SAS derivam de account keys, e só o service SAS se vincula a stored access policies. User delegation SAS é restrita a Blob/Data Lake e tem validade máxima de sete dias por delegation key. Uma SAS é credencial bearer: a posse pode bastar mesmo sem o portador ter atribuição de role Azure visível.

Valide cada token contra suas restrições assinadas de permissão/recurso/tempo. Não trate uma SAS tarjada ou expirada achada em código como acesso não autorizado atual.

### Key Vault, segredos e certificados

- Veja se o vault usa RBAC do Azure ou access policies legadas. O modelo ativo é controlado por `enableRbacAuthorization`; o modo RBAC invalida a avaliação de access policy para acesso ao plano de dados.
- Enumere quem lê segredos, chaves e certificados; quem altera acesso; e quem controla workloads com identidade que lê o vault.
- Revise acesso de rede público, firewall/private endpoints, soft delete, purge protection, logging, expiração de segredo e rotação.
- Separe operação de chave (sign/decrypt/wrap) de export de chave e de leitura de valor de segredo.
- Procure vault references copiadas para app settings sem isolamento de identidade correspondente.
- Teste backup/restore e permissões cross-subscription quando estiverem no escopo.

Autoridade de escrita em access policy legada no recurso do vault ainda pode virar autoconcessão no modo access-policy. No modo RBAC, o achado equivalente depende de `DataActions` ou de controle de atribuição de role, não de mutação de access policy legada.

### Ações equivalentes a credencial

Trate o seguinte como autoridade equivalente ou quase equivalente a credencial quando o escopo downstream corresponder:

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

- Extensões de VM, Run Command, serial console, discos/snapshots, imagens, custom script e boot diagnostics
- Slots de deployment de App Service/Functions, publishing credentials, SCM/Kudu, app settings, mounts de storage e managed identities
- Plano de controle/RBAC do AKS, federação de workload identity, kubeconfig, direitos sobre node/resource group e alcançabilidade da API privada
- Variáveis de ambiente de Container Apps/ACI, registries, identidades, revisões e superfícies de exec
- Automation accounts/runbooks, Logic Apps/connectors, linked services do Data Factory, deployment scripts e conexões de DevOps/serviço
- NSGs, route tables, IPs públicos, load balancers, private endpoints, DNS, peering, Bastion, firewalls e JIT VM access
- Autorização de plano de dados de SQL, Cosmos DB, Storage, Service Bus, Event Hubs e outros serviços

Mapeie se um principal sem acesso direto a dados consegue reconfigurar rede, identidade, código, diagnósticos, export, backup ou deployment para obter capacidade equivalente.

### Metodologia de teste

1. **Estabelecer contexto** - tenant, subscription, nuvem, principal, audience do token e estado PIM ativo.
2. **Inventariar os dois planos de role** - roles de diretório do Entra e roles de recurso do Azure, com grupos, escopo, herança, condições, estado elegível/ativo e definições custom.
3. **Mapear objetos de identidade** - aplicações, service principals, managed identities, owners, credenciais, federação e consent.
4. **Revisar os portões de policy** - Conditional Access, métodos de autenticação, config de PIM, Azure Policy, deny assignments e restrições de rede.
5. **Enumerar workloads/dados** - onde a modificação do plano de controle rende execução de código, uso de identidade, segredos, backups ou acesso ao plano de dados.
6. **Montar caminhos de acesso efetivo** - principal → permissão → mudança de recurso/identidade → privilégio ou dado downstream.
7. **Cruzar logs** - sign-in/audit do Entra, PIM, Azure Activity, logs de recurso e alertas de Defender/Sentinel onde houver.
8. **Reavaliar fronteiras** - guest/home tenant, herança de management group, teste/produção, ownership de grupo e workload identities.

### Validação

Por achado, inclua:

1. tenant/subscription e IDs exatos de principal/objeto
2. origem da atribuição, definição de role, escopo, herança, condição e estado PIM
3. resultado relevante de Conditional Access/autenticação
4. ação Azure/Graph exata e recurso alvo
5. permissão efetiva ou caminho entre planos demonstrado
6. pré-requisitos de policy, deny, rede, licenciamento ou configuração
7. evidência de audit/sign-in/activity e a correção no plano de controle certo

### Falsos positivos comuns

- Nome de role parece privilegiado, mas `Actions`/`DataActions` custom, condições, escopo ou deny assignments bloqueiam a ação alegada.
- Contributor reportado como capaz de atribuir roles sem `roleAssignments/write` nem caminho alternativo de workload/identidade.
- Atribuição PIM elegível descrita como acesso ativo permanente.
- Policy de Conditional Access existe, mas em report-only, excluída ou não aplicável ao principal/aplicação testado.
- App registration confundido com seu service principal em outro tenant.
- Managed identity existe, mas o testador não controla o host nem obtém token no contexto relevante.
- SAS expirada/revogada ou metadata de credencial reportada como acesso utilizável.
- Presumir que acesso ao ARM concede automaticamente acesso ao plano de dados do serviço.

### Ferramentas

#### Azure CLI e Microsoft Graph

Use a Azure CLI oficial para contexto de recurso e `az rest` para consultas ARM/Graph revisadas que um command group não expõe de forma limpa. Registre versões de CLI/API e as permissões solicitadas. Inventário amplo de diretório costuma exigir permissões de aplicação no Microsoft Graph e admin consent; ausência de resultado sob token fraco não prova que os objetos não existem.

#### Prowler (condicional)

O [Prowler](https://github.com/prowler-cloud/prowler) traz checagens de configuração/compliance para Azure mantidas. Instale uma release pinada e revisada em ambiente isolado:

```bash
python -m pip install 'prowler==<reviewed-version>'
prowler azure --az-cli-auth --subscription-ids <subscription-id>
```

Há outros modos documentados (service principal, browser e managed identity). Use um principal de auditoria somente leitura dedicado, com apenas as permissões de tenant/subscription documentadas. Limite os IDs de subscription de forma explícita, trate os relatórios como inventário sensível de ativos/identidades, considere volume/limitação de API e não habilite upload dos dados da avaliação para a nuvem sem aprovação. Achado do Prowler é pista de configuração; trace os caminhos efetivos de principal/ação/recurso antes de tratá-lo como explorável.

### Resumo

Segurança em Azure é um grafo de identidade e escopo atravessando Entra e ARM. Teste roles de diretório, RBAC do Azure, PIM, Conditional Access, service principals, managed identities, acesso delegado a storage, controle de workload e planos de dados de serviço como um único sistema, sempre preservando a distinção entre cada plano de controle.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
