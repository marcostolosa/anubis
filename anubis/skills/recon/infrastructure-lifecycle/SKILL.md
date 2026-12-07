---
name: infrastructure-lifecycle
description: Caca a infraestrutura abandonada ou com a posse desviada em que software, firmware, DNS, mail, sistema de update, pacote, script, telemetria e agente implantado ainda depositam confianca.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Infrastructure Lifecycle Trust

> Opere somente com autorizacao. Tudo aqui vale apenas dentro do escopo e da RoE
> carregados em ``anubis.guard``. Tocou em alvo fora de escopo, pare na hora.

## Quando usar
Use quando um produto, aplicacao, dispositivo, imagem ou organizacao continua
confiando num nome externo ou recurso de provedor cuja posse pode vencer, ser
apagada, ser reatribuida ou escapar da organizacao que deveria controla-la.

Isso e bem mais largo que subdomain takeover. O asset vulneravel pode disparar
request de saida para um bucket de update aposentado, carregar JavaScript de um
dominio abandonado, mandar mail para um MX expirado, consultar um WHOIS/RDAP
reatribuido, instalar de um namespace de pacote que nao existe mais ou fazer
beacon para um endpoint de telemetria/controle embutido. A propriedade de
seguranca que realmente importa aqui e uma so: a continuidade de posse ao longo de
toda a vida de cada consumidor daquela confianca. Nome externo nao e detalhe de
configuracao, e dependencia de seguranca de vida longa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### Grafo de consumidores da confianca
Modele cada dependencia como uma cadeia, do consumidor ate quem controla o
recurso hoje:

```text
consumidor/versao/deployment
  -> nome logico ou URL embutido
  -> cadeia de resolucao DNS/provedor/pacote
  -> dono/controlador atual
  -> conteudo/protocolo aceito
  -> privilegio e gatilho no consumidor
```

Registre cada peca em separado: onde a referencia esta armazenada (source,
binario, firmware, camada de imagem, config, banco, IaC, doc, metadado de update);
as versoes implantadas e se ainda rodam; tipo de endpoint, cadeia de resolucao,
requisito de TLS/assinatura/auth e ordem de fallback; posse atual e historica;
gatilho, frequencia, payload enviado e interpretacao da resposta; privilegio do
consumidor (origem de browser, installer/root, runner de CI, receptor de mail,
parser, agente ou processo de telemetria); dono do decommission,
renovacao/update e cobertura de monitoramento. Repita o mantra: dominio ou bucket
disponivel e so metade do achado. A outra metade e provar que um consumidor vivo e
in-scope ainda confia nele e mostrar o que ele aceitaria.

### Niveis de controle e de reivindicabilidade
Esses niveis nao sao a mesma coisa, entao nao colapse todos numa unica afirmacao
de "da pra tomar". Suba a escada degrau por degrau:

| Nivel | Evidencia |
|---|---|
| Indicador | NXDOMAIN, registro expirado, tombstone do provedor, pacote/recurso ausente |
| Disponibilidade autoritativa | Registrador/provedor/autoridade de pacote confirma que o nome/recurso exato pode ser adquirido ou vinculado |
| Aquisicao/controle | Tester autorizado controla o dominio registravel, o recurso, o namespace ou o binding de provedor |
| Identidade de protocolo | DNS exigido, binding de custom-host, certificado TLS, auth ou handshake de protocolo tem sucesso |
| Aceitacao pelo consumidor | Um consumidor vivo e in-scope contata o endpoint controlado e aceita a semantica de resposta relevante |

Anote para cada consumidor o nivel mais alto que voce de fato comprovou, nem um
degrau acima. E antes de adquirir ou de fazer o binding de provedor, pare e
verifique se esse controle ja receberia de imediato trafego de terceiro
existente: se receberia, aplique o plano de Passive Sensor e Sinkhole la embaixo
antes de encostar no recurso.

### Classes de dependencia de alto valor

**Update e distribuicao de codigo** - o padrao mais perigoso, porque o consumidor
costuma processar com privilegio alto.
- URL de update de firmware/software, manifest, indice de pacote, installer,
  driver, imagem de VM/container.
- Bucket de CDN/object storage servindo binario, script, template, regra,
  assinatura ou config.
- Import de JavaScript/CSS em browser e canal de auto-update desktop/mobile.
- Script de bootstrap, CI, devcontainer, build e instalacao.
- Canal de update de skill de model/agent, plugin, prompt, servidor MCP e
  definicao de ferramenta.

Registre o enforcement de assinatura, hash, certificado, pinning, versao/rollback
e content-type. Repare: TLS sozinho so autentica quem controla o dominio hoje, e
nao a continuidade com o publicador original. Quem tomou o dominio tambem tira um
certificado valido.

**Nomenclatura e resolucao de pacote** - aqui o jogo e sobre qual nome o
consumidor resolve e em que ordem.
- Nome de pacote publico/privado ausente, pacote com scope versus alias de
  executavel, namespace de plugin/modulo/template.
- Ordem de `PATH`, autoload, search path, registry, cache, mirror e fallback
  remoto.
- Hostname gerado por provedor ou nome de recurso globalmente unico liberado na
  exclusao.
- Alias legado mantido em manifest, lockfile, script ou produto instalado.

Nao registre nem publique nome candidato so para testa-lo sem autorizacao
explicita e plano de contencao; prove primeiro o comportamento de resolucao do
consumidor. E grave na cabeca: resposta de "missing" do registry nao e a mesma
coisa que "claimable". Regra de similaridade, reserva, security-hold, disputa e
unpublish podem travar um nome que devolve `404`. Carregue `npx_confusion` quando
o consumidor passa a tratar um executavel ausente como spec de pacote npm; outros
ecossistemas voce modela por conta propria, cada um com suas regras.

**Mail e identidade** - dominio que expira arrasta junto todo fluxo que depende
dele para provar quem voce e.
- Dominio organizacional, de fornecedor, de recuperacao, de notificacao ou de
  ex-funcionario expirado.
- Alvo MX e alias catch-all que ficam em aplicacao, address book, SSO, recuperacao
  de senha, certificado ou conta de fornecedor.
- OAuth redirect/logout URI, endpoint SAML, callback de webhook, allowlist de
  CORS/CSP e lista de origem confiavel amarrada a host aposentado.
- Verificacao de tenant por dominio e fluxo de identidade de suporte/admin.

Separe com clareza duas coisas: conseguir receber uma mensagem que voce mesmo
criou e interceptar correspondencia real de terceiros. Nao acesse mail que nao
tem a ver com o teste nem use secret/credencial que caiu na sua mao.

**Telemetria, controle e protocolo** - tudo que o sistema implantado fala de
volta para casa.
- Endpoint de crash reporting, analytics, licensing, ativacao, NTP/DNS, suporte e
  health-check.
- Dominio de agent/controller, webshell/C2, webhook, exfiltracao ou callback
  hardcoded em sistema implantado.
- Endpoint WHOIS/RDAP aposentado, servico de validacao de certificado, keyserver,
  mirror, proxy e dependencia de service discovery hardcoded.
- Dominio de gerencia local/remota em appliance, app mobile, extensao e imagem de
  container.

Trate todo trafego de entrada inesperado como potencialmente sensivel. Receber de
forma passiva nao te autoriza a interagir, emitir comando, usar credencial nem
expandir alem do proposito que foi aprovado para o sensor.

### Descoberta

**Corpus de source, imagem e firmware** - garimpe hostname, URL, dominio de email,
nome de bucket, nome de pacote, endpoint de registry e subject de certificado de:
source e historico, lockfile, CI/IaC, asset de release, SBOM; camada de
container/VM (inclusive arquivo deletado la no historico); rootfs de firmware,
string/recurso, script, config, exemplo e logica do updater; bundle
JavaScript/mobile/desktop, extensao, template e doc; log e captura de rede de uma
operacao normal controlada.

Extraia em estagios, nunca com uma unica regex gigante que pega tudo e confia em
nada:

```bash
# URLs e emails
rg -n -i 'https?://|wss?://|s3[.-]|blob\.core\.|[A-Z0-9._%+-]+@[A-Z0-9.-]+' extracted/

# depois consulte chaves de config format-aware, dados DNS/MX, metadado de
# certificado, manifest de pacote e string de binario por hostname/namespace nu.
```

Passe cada candidato a bare-hostname por um filtro contra falso positivo de prosa,
source map, teste e dado gerado. Deduplique camada content-addressed e boilerplate
de fornecedor para nao inflar a prevalencia e achar que uma dependencia e mais
comum do que e. Preserve, para cada candidato, o arquivo de origem, o hash do
artefato, a versao e o contexto semantico ao redor.

**Historico de posse e resolucao** - resolva A/AAAA/CNAME/NS/MX/TXT/CAA guardando
a cadeia completa; cheque o estado atual no registrador/provedor por fonte
autoritativa (incluindo binding de custom-domain e regra de reserva); use DNS
historico, CT, WHOIS/RDAP, metadado de pacote, historico de source e cronologia
de release para estabelecer quando e como a posse desviou; identifique resposta
wildcard/catch-all, dominio estacionado, tombstone de provedor e IP de cloud
reutilizado que imitam disponibilidade sem de fato estarem livres; compare o build
vulneravel com o atual para saber se a referencia foi removida, substituida ou
endurecida, registrando CAA, DNSSEC/DANE, requisito de emissao de
certificado/custom-host, pinning, trust store embutido e assinatura de conteudo
independente. Nao caia na armadilha de confiar so num `404`, NXDOMAIN ou
"NoSuchBucket": provedor reserva nome, exige verificacao de posse ou devolve erro
identico para recurso proprio/privado, e o que parece livre nao esta.

**Confirmacao de consumidor vivo** - dentro do escopo, observe um consumidor
controlado por um destes caminhos: code/dataflow offline do gatilho ate a request
e ate quem consome a resposta; log de proxy DNS/HTTP em laboratorio; captura de
pacote ou tracing de processo/rede numa operacao normal de teste; endpoint canary
de propriedade do tester ligado por uma setting suportada; ou telemetria de
sensor/sinkhole que ja foi autorizada. Registre metodo/protocolo, SNI/Host,
header, auth, classificacao do corpo, cadencia de retry, verificacao TLS e como a
resposta e parseada ou executada.

### Analise de seguranca
Faca as perguntas nesta ordem, uma de cada vez:
1. A posse/controle pode mesmo passar para parte nao relacionada?
2. Um consumidor implantado e in-scope ainda resolve ou contata o recurso?
3. Quais checagens de autenticidade/integridade sobrevivem ao takeover do
   endpoint?
4. Quais campos de resposta/conteudo/mensagem de protocolo o controlador pode
   influenciar?
5. Sob qual identidade e privilegio o consumidor processa isso?
6. O gatilho e automatico, agendado, administrativo, acionado por usuario ou so
   de update?
7. Qual populacao e quais versoes seguem afetadas?
8. Qual nivel de reivindicabilidade esta comprovado, e a aquisicao e necessaria
   para o resto?
9. A aquisicao poderia receber trafego ou dado fora de escopo?
10. Este nome serve varios consumidores distintos que exigem analise de impacto
    separada?

Os padroes de maior impacto sao estes: conteudo de update/pacote sem assinatura ou
fracamente verificado processado com privilegio de sistema/admin; JavaScript
carregado sob origem web confiavel ou allowlist de CSP; mail de
recuperacao/identidade entregue a dominio re-registrado; secret ou metadado de
dispositivo enviado automaticamente a endpoint reatribuido; resposta de
controle/telemetria parseada como comando, config, template ou conteudo
executavel; verificacao de CA/dominio, service discovery ou logica de protocolo
dependendo de posse externa mutavel.

### Passive Sensor e Sinkhole
Operar um dominio ou recurso de provedor que recebe trafego real de terceiro e
outro patamar de tratamento de dado, nao e a hospedagem comum de um PoC. Antes de
habilitar qualquer sensor, deixe definido: autorizacao escrita e responsavel
legal/privacidade; protocolo aceito e politica de nao interacao; minimizacao de
coleta, criptografia, controle de acesso, retencao, exclusao e redacao; tratamento
para credencial, dado pessoal, malware ou vitima fora de escopo;
notificacao/escalonamento e coordenacao com provedor/registrador; proibicao de
comando, tentativa de auth, entrega de payload ou uso de secret recebido. Prefira
metadado agregado ou um canary unico controlado pelo tester. E nunca exponha de
proposito um produto genuinamente vulneravel para colher exploracao selvagem sem
uma autorizacao de deployment separada e uma revisao de contencao.

### Relacao com outras skills
- `subdomain_takeover` para registro DNS dangling ou binding de custom-domain em
  provedor. Expiracao/re-registro de dominio registravel, identidade MX ou
  endpoint de software embutido fica nesta skill.
- `source_aware_sast` para confirmacao dirigida de source/dataflow; presenca de
  string nao prova posse atual nem consumo vivo.
- `agentic_system_security` so quando o endpoint fornece ou controla skill de IA,
  plugin, adaptador MCP/model, definicao de ferramenta ou autoridade efetiva de
  agente.
- `semantic_confusion` so quando uma decisao de seguranca e um consumidor
  privilegiado usam representacao ou resultado de resolucao diferente para o mesmo
  endpoint/pacote/alias. Desvio temporal puro de posse nao exige isso.

### Entregavel de validacao
Inclua: artefato/versao/deployment exato do consumidor e local da referencia;
cadeia completa de resolucao DNS/provedor/pacote e evidencia de posse atual; linha
do tempo historica de posse/decommission; gatilho e semantica de resposta aceita
confirmados ao vivo ou no source; comportamento de TLS/assinatura/hash/auth;
privilegio do consumidor, populacao afetada e pre-requisito de config; evidencia
de posse controlada/canary quando autorizado; nivel mais alto de reivindicabilidade
e confianca na evidencia de consumidor vivo; autorizacao de sensor quando a
aquisicao puder receber trafego existente; analise de impacto separada por
consumidor de mail, identidade, update, telemetria, codigo ou controle; e
remediacao no endpoint e em todo consumidor retido.

### Falsos positivos comuns
- NXDOMAIN/tombstone com nome que nao pode ser registrado nem vinculado.
- URL hardcoded so em codigo morto, exemplo, teste ou versao nao implantada.
- Request viva indo para wildcard/catch-all do fornecedor apesar de um recurso
  aparentemente ausente.
- Conteudo de update assinado de forma independente e endpoint reatribuido incapaz
  de produzir artefato aceito (ainda assim, exposicao de metadado, supressao de
  update, campo de manifest sem assinatura e rollback exigem analise).
- Dominio expirado so na documentacao, ausente de auth, mail, software e config
  implantada.
- Nome de pacote nao registrado mas o consumidor pinado em registry privado sem
  fallback publico, scope roteado por `.npmrc`, ou comando ja satisfeito por
  binario local.
- Nome nao registrado mas bloqueado por politica de registry, reserva, disputa ou
  unpublish.
- Trafego de entrada no sensor nao atribuivel a consumidor/versao in-scope.

### Remediacao
Remova ou substitua a referencia em toda versao suportada e implantada; mantenha
posse defensiva de dominio/nome embutido pela vida util realista do consumidor;
assine conteudo de update/config/pacote com chave gerenciada de forma
independente e rotacionavel, aplicando politica de rollback/versao; elimine
fallback publico implicito e pine registry, publicador, hash e identidade de
plugin; inventarie dependencia de dominio/MX/provedor/pacote no fluxo de
decommission e no monitoramento continuo; revogue credencial/token antigo,
rotacione a confianca e ofereca caminho de migracao/kill-switch para cliente
orfao; monitore DNS, CT, registrador, binding de provedor, namespace de pacote e
trafego de saida vivo em busca de desvio de posse.

### Resumo
Nome externo e dependencia de seguranca de vida longa. Rastreie cada consumidor
ate seu controlador atual, prove que o software implantado ainda confia no
endpoint, analise as checagens de autenticidade e o privilegio de processamento,
e gerencie a posse enquanto qualquer cliente suportado ou abandonado ainda puder
fazer callback.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventario de assets no grafo (hosts, servicos, endpoints, parametros) e hipoteses
priorizadas por exposicao.
