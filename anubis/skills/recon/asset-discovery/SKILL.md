---
name: asset-discovery
description: Mapeamento passivo da superficie de ataque indo alem do brute force de subdominio - certificate transparency, pivo por SAN de TLS, DNS passivo e enumeracao de ASN/IP, iterando ate o inventario parar de crescer.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Asset Discovery

> Opere somente com autorizacao. Tudo aqui vale apenas dentro do escopo e da RoE
> carregados em ``anubis.guard``. Tocou em alvo fora de escopo, pare na hora.

## Quando usar
Use quando a semente que voce recebeu e enxuta (um dominio, o nome de uma
organizacao) mas a pegada real do alvo e ordens de grandeza maior: o host que
ninguem lembra que existe, o staging batizado com nome interno, a empresa
adquirida, a infra que nunca apareceu em wordlist nenhuma. Uma ressalva de
escopo: so dispare isso quando todos os subdominios e assets ligados ao alvo
estiverem in-scope, porque a descoberta ampla puxa host muito alem da semente e
voce nao quer tocar no que nao pode.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
O objetivo e construir um inventario amplo e sem duplicatas a partir de
inteligencia passiva (CT, metadados de certificado TLS, DNS passivo e dados de
ASN/IP) e so entao colapsar tudo numa superficie sondada e classificada. Pense em
cada certificado, registro DNS e IP como um fio que leva a mais assets: por isso
o trabalho e iterativo. Todo nome novo que cai na sua mao vira uma semente nova, e
voce repete o ciclo ate o conjunto parar de crescer. Nao tente adivinhar o
tamanho final de antemao; deixe os dados expandirem sozinhos.

### O que a descoberta ampla pega
- Host com certificado emitido (log CT) mas ausente do brute force de DNS.
- Hostname interno/staging/pre-producao vazado em lista SAN.
- Dominio irmao e de aquisicao que compartilha certificado, ASN ou faixa de IP
  com a semente.
- Certificado wildcard e de vida curta revelando convencao de nome
  (`*.internal.example.com`, `k8s-*`, `argocd.*`).
- Faixa de IP do ASN servindo servico sem nome DNS, e virtual host co-localizado
  em IP compartilhado.
- Servico nao-HTTP em host descoberto (banco, broker, porta de administracao).

### Fontes de alto valor

**Certificate Transparency (CT)** - quase todo certificado publicamente confiavel
cai nesses logs, entao essa e a fonte mais rica e mais barata que existe. Consulte
de dois jeitos: por dominio (casando SAN/CN) e por organizacao.
- crt.sh (gratis, sem key):
  `curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u`
  e por org em `https://crt.sh/?O=Example+Inc&output=json`.
- Censys/Shodan/Fofa (com key): busque por `parsed.names`,
  `parsed.subject.organization` ou `fingerprint_sha256` e pivote para todo host
  que serve aquele certificado.
- Cruze indices (certspotter, Google CT, chaos) - nenhum log isolado e completo.
- Wildcard revela o esquema interno mesmo quando o host resolve em privado; use-o
  para semear palpite dirigido (`grafana.corp`, `ci.corp`, `vault.corp`).

**SAN/CN do certificado TLS** - o certificado e um delator: ele carrega mais nome
do que o que voce consultou.
- Expanda a SAN: um certificado lista varios hostname (marketing + api + admin +
  interno); extraia todos, nao so o nome consultado.
- Pivo por fingerprint compartilhado amarra assets dispersos a um dono, e pivo por
  `subject.organization`/`organizationalUnit` agrupa certificados do mesmo alvo.
- Leitura ativa pega nome nunca submetido a CT publico:
  `echo | openssl s_client -connect HOST:443 -servername HOST 2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative Name'`
- SAN como `localhost`, `*.internal`, `*.svc.cluster.local` ou nome RFC1918 num
  certificado publico expoe a nomenclatura interna, as vezes servico interno
  exposto.

**DNS passivo** - resolver nao basta; voce quer tambem o que ja resolveu um dia.
- Resolva cada nome para frente (A/AAAA/CNAME) e guarde a cadeia CNAME, que revela
  terceiros e CDN. PTR nos IPs traz host co-localizado. DNS historico
  (SecurityTrails, VirusTotal, chaos, provedores de passivedns) recupera nome que
  nao resolve mais mas pode frontar infra viva.

**ASN e faixa de IP** - util quando a org roda metal proprio, inutil (ou
enganoso) em cloud.
- Mapeie o IP para o ASN e netblock
  (`whois -h whois.cymru.com " -v <IP>"` ou consulta BGP/ASN). Se a org tem ASN
  proprio, enumere os prefixos anunciados. Em cloud o IP e do provedor, nao da
  org - pivote por cert/vhost, nao por netblock.

### Ferramental recomendado
Tudo isso ja esta no sandbox e tudo cospe JSON para encadear sem parser
intermediario:
- `subfinder -d example.com -all -recursive -silent -oJ -o subs.jsonl`
- `httpx -l hosts.txt -tls-grab -json` (sondagem + captura de cert/SAN).
- `naabu -list hosts.txt -top-ports 100 -verify -silent` (servico nao-HTTP).
- `curl` + `jq` para crt.sh e outras APIs de indice; `openssl s_client` para
  leitura ativa de cert; `dig`/`nslookup` para resolucao direta/reversa e cadeia
  CNAME; `whois` para ASN/netblock. CT + DNS passivo + subfinder juntos superam
  qualquer fonte isolada; se faltar ferramenta, instale no sandbox em runtime.

### Tecnicas centrais
- **Expansao iterativa da semente**: cada nome, PTR, alvo de CNAME e SAN vira
  semente; repita CT -> SAN -> DNS passivo -> ASN/faixa ate convergir.
- **Pivo por fingerprint**: busque o `fingerprint_sha256` no Censys/Shodan - o
  vinculo cross-asset mais forte para amarrar aquisicao e shadow infra.
- **Inferencia de convencao**: gere candidato dirigido
  (`<service>.<env>.example.com`) a partir do esquema observado, em vez de brute
  force cego.
- **Descoberta IP-first**: varra faixa de ASN com naabu/httpx e leia o certificado
  servido (`httpx -tls-grab` ou `openssl s_client`) para achar servico sem DNS.
- **Avancadas**: coleta ativa de SAN em faixa inteira; hash de favicon/resposta
  (`httpx -favicon`, pivo por hash no Shodan) agrupando instancias do mesmo app;
  diferencial de vhost sondando um IP com varios `Host:`; diff de CT/DNS historico
  para destacar certificado recem-emitido e host recem-aparecido.

### Consolidacao e sondagem
1. Deduplique nome e IP num inventario unico, registrando a fonte de cada asset
   para confianca.
2. Sonde host vivo com httpx, capturando status/title/tech/server e SAN numa
   passada (cada SAN coletado volta como semente):
   `httpx -l hosts.txt -sc -title -server -td -tls-grab -json -o assets.jsonl`
3. Classifique por funcao a partir de title/tech/path (app, API, marketing, auth,
   CI/CD, observabilidade, storage, admin, VCS, mail), agrupando por papel e nao
   por produto.
4. Varra porta dos host interessantes com naabu em busca de servico nao-HTTP.
5. Priorize por exposicao e valor e entregue cada achado a skill especialista:
   dashboard/debug/metadados -> `information_disclosure`; login/admin com
   credencial fraca -> `weak_password_detection`; DNS dangling -> 
   `subdomain_takeover`; console/metadados de cloud -> `aws`/`gcp`/`kubernetes`.

### Como testar
1. Semente: dominio, razao social, IP conhecido, dominio de email, org no host de
   codigo.
2. CT: todos os certificados por dominio e por organizacao (crt.sh,
   Censys/Shodan).
3. SAN/CN: parseie cada CN e SAN (`httpx -tls-grab` ou `openssl s_client`); nome
   novo e semente nova.
4. DNS passivo: resolucao direta/reversa com `dig` e registro historico.
5. ASN/IP: `whois` no netblock/ASN para expandir faixa e varrer host vivo.
6. Pivo TLS ativo: `httpx -tls-grab` em IP/porta vivos para capturar SAN ausente
   do CT publico.
7. Consolide, sonde com httpx, classifique e encaminhe aos especialistas.

### Validacao e falsos positivos
- Confirme que cada asset realmente resolve e serve conteudo (resultado vivo do
  httpx, nao so hit passivo).
- Atribua o asset ao alvo por org de certificado, fingerprint compartilhado ou DNS
  sob dominio semente; deduplique alias de vhost e edge de CDN ate origens
  distintas; registre a procedencia.
- Descarte hostname de CDN/edge e nome default de provedor, vizinho de shared
  hosting no mesmo IP, entrada de DNS historico obsoleta e hostname wildcard que
  nunca resolve.

### Impacto e dicas de operador
- A superficie cresce com host esquecido, de staging e com nome interno que o
  brute force nao pega, servico mal configurado exposto por hostname interno
  vazado, e atribuicao de shadow infra/aquisicao/dominio irmao; o resultado e um
  inventario priorizado que alimenta as skills downstream.
- Rode o pipeline em loop ate convergir. crt.sh e a fonte mais barata (sem key);
  Censys/Shodan acrescentam pivo por fingerprint e por vhost com key. Capture
  sempre o cert do host vivo (`httpx -tls-grab`). SAN com cara de interno e a
  pista de maior sinal; wildcard revela convencao de nome. Agrupe por funcao e
  mantenha JSON do comeco ao fim (`subfinder` -> `dig` -> `httpx` -> `naabu`).
- Respeite o perfil de ruido: em `quiet` fique na inteligencia passiva (CT, DNS
  historico, APIs de indice) e evite a varredura ativa de faixa inteira, que
  acende alarme e queima o engajamento antes da hora.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventario de assets no grafo (hosts, servicos, endpoints, parametros) e hipoteses
priorizadas por exposicao.
