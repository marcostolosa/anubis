---
name: infrastructure-lifecycle
description: Descoberta e análise de segurança de infraestrutura abandonada ou com posse desviada em que software, firmware, DNS, mail, sistemas de update, pacotes, scripts, telemetria e agentes implantados confiam
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/reconnaissance/infrastructure_lyfecycle.md
---

# Infrastructure Lifecycle Trust

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Descoberta e análise de segurança de infraestrutura abandonada ou com posse desviada em que software, firmware, DNS, mail, sistemas de update, pacotes, scripts, telemetria e agentes implantados confiam

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill quando um produto, aplicação, dispositivo, imagem ou organização continua confiando num nome externo ou recurso de provedor cuja posse pode vencer, ser deletada, ser reatribuída ou sair da organização pretendida.

Isso é mais amplo que subdomain takeover. O asset vulnerável pode fazer requisições de saída para um bucket de update aposentado, carregar JavaScript de um domínio abandonado, enviar mail para um domínio MX expirado, consultar um servidor WHOIS/RDAP reatribuído, instalar de um namespace de pacote inexistente ou fazer beacon para um endpoint de telemetria/controle embutido. A propriedade de segurança é a continuidade de posse ao longo de toda a vida de cada consumidor da confiança.

### Grafo de consumidores da confiança

Modele cada dependência:

```text
consumer/version/deployment
  -> embedded logical name or URL
  -> DNS/provider/package resolution chain
  -> current owner/controller
  -> content/protocol accepted
  -> privilege and trigger in the consumer
```

Registre separadamente:

- onde a referência está armazenada: source, binário, firmware, camada de imagem, config, banco, IaC, documentação, metadados de update
- versões implantadas e se o consumidor ainda roda
- tipo de endpoint, cadeia de resolução, requisitos de TLS/assinatura/autenticação e ordem de fallback
- posse atual do registro/provedor e posse histórica
- gatilho da requisição, frequência, payload/dados enviados e interpretação da resposta/conteúdo
- privilégio do consumidor: origem de browser, installer/root, runner de CI, receptor de mail, parser, agente ou processo de telemetria
- dono do decommission, processo de renovação/update e cobertura de monitoramento

Um domínio ou bucket estar disponível é só metade do achado. Mostre que um consumidor vivo e in-scope ainda confia nele e o que esse consumidor aceitaria.

### Níveis de controle e de reivindicabilidade

Não colapse estes níveis numa única afirmação:

| Nível | Evidência |
|---|---|
| Indicador | NXDOMAIN, registro expirado, tombstone do provedor, pacote/recurso ausente |
| Disponibilidade autoritativa | Registrador/provedor/autoridade de pacote confirma que o nome/recurso exato pode ser adquirido ou vinculado |
| Aquisição/controle | Tester autorizado controla o domínio registrável, o recurso, o namespace ou o binding de provedor |
| Identidade de protocolo | DNS exigido, binding de custom-host, certificado TLS, autenticação ou handshake de protocolo tem sucesso |
| Aceitação pelo consumidor | Um consumidor vivo e in-scope contata o endpoint controlado e aceita a semântica de resposta relevante |

Registre o nível mais alto comprovado para cada consumidor. Antes da aquisição ou do binding de provedor, determine se o controle pode receber imediatamente tráfego de terceiros existente e aplique o plano de Passive Sensor e Sinkhole abaixo.

### Classes de dependência de alto valor

#### Update e distribuição de código

- URLs de update de firmware/software, manifests, índices de pacote, installers, drivers, imagens de VM/container
- buckets de CDN/object storage servindo binários, scripts, templates, regras, assinaturas ou configuração
- imports de JavaScript/CSS em browser e canais de auto-update desktop/mobile
- scripts de bootstrap, CI, devcontainer, build e instalação
- canais de update de model/agent skill, plugin, prompt, servidor MCP e definição de ferramenta

Registre enforcement de assinatura, hash, certificado, pinning, versão/rollback e content-type. TLS sozinho autentica o controlador atual do domínio, não a continuidade com o publicador original.

#### Nomenclatura e resolução de pacote

- nomes de pacote públicos/privados ausentes, pacote com scope versus alias de executável, namespaces de plugin/módulo/template
- ordem de `PATH`, autoload, search path, registry, cache, mirror e fallback remoto
- hostnames gerados por provedor ou nomes de recurso globalmente únicos liberados na exclusão
- aliases legados mantidos em manifests, lockfiles, scripts ou produtos instalados

Não registre nem publique nomes candidatos só para testá-los sem autorização explícita e um plano de contenção. Prove primeiro o comportamento de resolução do consumidor.

Respostas de "missing" do registry não são intercambiáveis com "claimable".
Regras de similaridade, reserva, security-hold, disputa e unpublish podem bloquear
um nome que retorna `404`; verifique posse e política do registry separadamente.
Carregue `npx_confusion` quando o consumidor passa a tratar um executável ausente
como spec de pacote npm. Modele outros ecossistemas de forma independente em vez
de assumir que a ordem de resolução do npm vale para eles.

#### Mail e identidade

- domínios organizacionais, de fornecedor, de recuperação, de notificação ou de ex-funcionário expirados
- alvos MX e aliases catch-all que permanecem em aplicações, address books, SSO, recuperação de senha, certificados ou contas de fornecedor
- OAuth redirect/logout URIs, endpoints SAML, callbacks de webhook, allowlists de CORS/CSP e listas de origem confiável amarradas a hosts aposentados
- verificação de tenant por domínio e fluxos de identidade de suporte/administração

Diferencie a capacidade de receber uma mensagem criada pelo tester da interceptação de correspondência real. Não acesse mail não relacionado nem use secrets/credenciais recebidos.

#### Telemetria, controle e infraestrutura de protocolo

- endpoints de crash reporting, analytics, licensing, ativação, NTP/DNS, suporte e health-check
- domínios de agent/controller, webshell/C2, webhook, exfiltração ou callback hardcoded em sistemas implantados
- endpoints WHOIS/RDAP aposentados, serviços de validação de certificado, keyservers, mirrors, proxies e dependências de service discovery hardcoded
- domínios de gerência local/remota em appliances, apps mobile, extensões e imagens de container

Trate tráfego de entrada inesperado como potencialmente sensível. Receber passivamente não autoriza interação, emissão de comando, uso de credencial nem expansão além do propósito aprovado do sensor.

### Descoberta

#### Corpus de source, imagem e firmware

Extraia hostnames, URLs, domínios de email, nomes de bucket, nomes de pacote, endpoints de registry e subjects de certificado de:

- source e histórico, lockfiles, CI/IaC, assets de release, SBOMs
- camadas de container/VM, incluindo histórico de arquivos deletados
- rootfs de firmware, strings/recursos, scripts, configs, exemplos e lógica do updater
- bundles JavaScript/mobile/desktop, extensões, templates e documentação
- logs e capturas de rede de operação normal controlada

Use extração em estágios em vez de depender de uma regex ampla única:

```bash
# URLs and email addresses
rg -n -i 'https?://|wss?://|s3[.-]|blob\.core\.|[A-Z0-9._%+-]+@[A-Z0-9.-]+' extracted/

# Then query format-aware config keys, DNS/MX data, certificate metadata,
# package manifests, and binary strings for bare hostnames/namespaces.
```

Revise candidatos a bare-hostname contra falsos positivos de prosa, source map, teste e dado gerado. Deduplique camadas content-addressed e boilerplate repetido de fornecedor para não inflar a prevalência. Preserve o arquivo de origem, o hash do artefato, a versão e o contexto semântico ao redor de cada candidato.

#### Histórico de posse e resolução

- Resolva A/AAAA/CNAME/NS/MX/TXT/CAA e guarde as cadeias completas.
- Cheque o estado atual do recurso no registrador/provedor por fontes autoritativas, incluindo binding de custom-domain e regras de reserva.
- Use DNS histórico, CT, WHOIS/RDAP, metadados de pacote, histórico de source e cronologia de releases para estabelecer o desvio de posse.
- Identifique respostas wildcard/catch-all, domínios estacionados, tombstones de provedor e IPs de cloud reutilizados que imitam disponibilidade.
- Compare builds vulneráveis/atuais para saber se a referência foi removida, substituída ou endurecida criptograficamente. Registre CAA, DNSSEC/DANE quando relevante, requisitos de emissão de certificado/custom-host, pinning, trust stores embutidos e assinaturas de conteúdo independentes.

Não confie só num `404` HTTP, NXDOMAIN ou "NoSuchBucket". Provedores reservam nomes, exigem verificação de posse ou devolvem erros idênticos para recursos próprios/privados.

#### Confirmação de consumidor vivo

Dentro do escopo, observe um consumidor controlado por:

- code/dataflow offline do gatilho até a requisição e o consumidor da resposta
- logs de proxy DNS/HTTP em laboratório
- captura de pacote ou tracing de processo/rede durante uma operação normal de teste
- um endpoint canary de propriedade do tester configurado por uma setting suportada
- telemetria de sensor/sinkhole já autorizada

Registre método/protocolo da requisição, SNI/Host, headers, autenticação, classificação dos dados do corpo, cadência de retry, verificação TLS e como a resposta é parseada ou executada.

### Análise de segurança

Pergunte na ordem:

1. A posse/controle pode de fato passar para uma parte não relacionada?
2. Um consumidor implantado e in-scope ainda resolve ou contata o recurso?
3. Quais checagens de autenticidade/integridade sobrevivem ao takeover do endpoint?
4. Quais campos de resposta/conteúdo/mensagens de protocolo o controlador pode influenciar?
5. Sob qual identidade e privilégio o consumidor processa isso?
6. O gatilho é automático, agendado, administrativo, acionado por usuário ou só de update?
7. Qual população e quais versões continuam afetadas?
8. Qual nível de reivindicabilidade está comprovado, e a aquisição é necessária para as perguntas restantes?
9. A aquisição poderia receber tráfego ou dados fora de escopo?
10. Este nome serve vários consumidores distintos que exigem semântica e análise de impacto separadas?

Padrões de alto impacto incluem:

- conteúdo de update/pacote sem assinatura ou fracamente verificado processado com privilégio de sistema/administrador
- JavaScript carregado sob origem web confiável ou allowlist de CSP
- mensagens de mail/recuperação/identidade entregues a um domínio re-registrado
- secrets ou metadados de dispositivo enviados automaticamente a um endpoint reatribuído
- respostas confiáveis de controle/telemetria parseadas como comandos, config, templates ou conteúdo executável
- verificação de CA/domínio, service discovery ou lógica de protocolo dependendo de posse externa mutável

### Tratamento de Passive Sensor e Sinkhole

Operar um domínio ou recurso de provedor que recebe tráfego real de terceiros é uma atividade de tratamento de dados à parte, não hospedagem comum de prova de conceito. Antes de habilitar, defina:

- autorização escrita e responsável legal/privacidade
- protocolos aceitos e política de não interação
- minimização de coleta, criptografia, controle de acesso, retenção, exclusão e redação
- tratamento para credenciais, dados pessoais, malware ou vítimas fora de escopo
- notificação/escalonamento e coordenação com provedor/registrador
- proibição de comandos, tentativas de autenticação, entrega de payload ou uso de secrets recebidos

Prefira metadados agregados ou um canary único controlado pelo tester. Não exponha deliberadamente um produto genuinamente vulnerável para coletar exploração selvagem sem autorização de deployment separada e revisão de contenção.

### Relação com outras skills

- Carregue `subdomain_takeover` para registros DNS dangling ou bindings de custom-domain em provedores. Expiração/re-registro comum de um domínio registrável, identidade MX ou endpoint de software embutido permanece nesta skill.
- Carregue `source_aware_sast` para confirmação direcionada de source/dataflow; presença de string não prova posse atual nem consumo vivo.
- Carregue `agentic_system_security` só quando o endpoint fornecer ou controlar skills de IA, plugins, adaptadores MCP/model, definições de ferramenta ou autoridade efetiva de agente.
- Carregue `semantic_confusion` só quando uma decisão de segurança e um consumidor privilegiado usarem representações ou resultados de resolução diferentes para o mesmo endpoint/pacote/alias. Desvio temporal puro de posse não exige isso.

### Entregável de validação

Inclua:

1. artefato/versão/deployment exato do consumidor e localização da referência
2. cadeia completa de resolução DNS/provedor/pacote e evidência de posse atual
3. linha do tempo histórica de posse/decommission
4. gatilho da requisição e semântica de resposta aceita, confirmados ao vivo ou no source
5. comportamento de TLS/assinatura/hash/autenticação
6. privilégio do consumidor, população afetada e pré-requisitos de configuração
7. evidência de posse controlada/canary quando autorizado
8. nível mais alto de reivindicabilidade e confiança na evidência de consumidor vivo/prevalência
9. autorização de sensor/tratamento de dados quando a aquisição puder receber tráfego existente
10. análise de impacto separada para cada consumidor de mail, identidade, update, telemetria, código ou controle
11. remediação tanto no endpoint quanto em todo consumidor retido

### Falsos positivos comuns

- NXDOMAIN/tombstone de provedor com um nome que não pode ser registrado nem vinculado.
- URL hardcoded presente só em código morto, exemplos, testes ou versão não implantada.
- Requisições vivas vão para um wildcard/catch-all controlado pelo fornecedor apesar de um recurso específico aparentemente ausente.
- O conteúdo de update é assinado de forma independente e o endpoint reatribuído não consegue produzir um artefato aceito; isso normalmente bloqueia o impacto de código forjado, mas exposição de metadados, supressão de update, campos de manifest sem assinatura e comportamento de rollback/versão ainda exigem análise.
- Domínio expirado aparece na documentação mas está ausente da autenticação, do mail, do software e da configuração implantada.
- Um nome de pacote não está registrado, mas o consumidor está pinado num registry privado sem fallback público, o scope é roteado por `.npmrc`, ou o comando já é satisfeito por um binário instalado localmente.
- O nome não está registrado, mas política de registry, reserva, disputa ou estado de unpublish impedem o registro contestado.
- O tráfego de entrada no sensor não pode ser atribuído a um consumidor/versão in-scope.

### Remediação

- Remova ou substitua as referências em toda versão suportada e ainda implantada.
- Mantenha posse defensiva de domínios/nomes de recurso embutidos externamente pela vida útil realista do consumidor.
- Assine conteúdo de update/config/pacote com chaves gerenciadas de forma independente e rotacionáveis, e aplique política de rollback/versão.
- Elimine fallback público implícito; pine registries, publicadores, hashes e identidades de plugin.
- Inventarie dependências de domínio/MX/provedor/pacote nos fluxos de decommission e no monitoramento contínuo.
- Revogue credenciais/tokens antigos, rotacione a confiança e ofereça caminho de migração/kill-switch para clientes órfãos.
- Monitore DNS, CT, registrador, binding de provedor, namespace de pacote e tráfego de saída vivo em busca de desvio de posse.

### Resumo

Nomes externos são dependências de segurança de vida longa. Rastreie cada consumidor até seu controlador atual, prove que o software implantado ainda confia no endpoint, analise as checagens de autenticidade e o privilégio de processamento, e gerencie a posse enquanto qualquer cliente suportado ou abandonado ainda puder fazer callback.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
