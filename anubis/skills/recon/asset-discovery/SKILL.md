---
name: asset-discovery
description: Descoberta passiva de assets e superfície de ataque via certificate transparency, pivô por SAN de TLS, DNS passivo e enumeração de ASN/IP para achar hosts além do brute force de subdomínio
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/reconnaissance/asset_discovery.md
---

# Asset Discovery

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Descoberta passiva de assets e superfície de ataque via certificate transparency, pivô por SAN de TLS, DNS passivo e enumeração de ASN/IP para achar hosts além do brute force de subdomínio

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A maioria dos engajamentos começa com uma semente pequena (um domínio, um nome de organização), mas a superfície de ataque real é bem maior: hosts esquecidos, serviços de staging com nome interno, aquisições e infraestrutura que nunca aparece em wordlist. Monte um inventário amplo e deduplicado com inteligência passiva - certificate transparency, metadados de certificado TLS, DNS passivo e dados de ASN/IP - e então reduza tudo a uma superfície de ataque sondada e classificada. O objetivo é cobertura e pivô: cada certificado, registro DNS e IP é uma pista para mais assets.

Só use esta skill quando todos os subdomínios e assets relacionados ao alvo estiverem in-scope - a descoberta ampla puxa hosts muito além da semente.

### Superfície de ataque

- Hosts descobríveis por certificados emitidos (logs CT) mas ausentes do brute force de DNS
- Hostnames internos/staging/pré-produção vazados em listas SAN de certificados
- Domínios irmãos e de aquisição que compartilham certificados, ASNs ou faixas de IP com a semente
- Certificados wildcard e de vida curta revelando convenções de nomenclatura (`*.internal.example.com`, `k8s-*`, `argocd.*`)
- Faixas de IP pertencentes ao ASN hospedando serviços sem nenhum nome DNS
- Virtual hosts co-localizados em IPs compartilhados (várias aplicações atrás de um endereço)
- Serviços não-HTTP em hosts descobertos (bancos, brokers, portas de administração)

### Fontes de alto valor

#### Certificate Transparency (CT)

Os logs CT registram quase todo certificado publicamente confiável. Consulte por domínio (casa SAN/CN) e por nome de organização.

- **crt.sh** (grátis, sem key):
  - Por domínio incluindo subdomínios: `curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u`
  - Por organização: `https://crt.sh/?O=Example+Inc&output=json`
- **Censys / Shodan / Fofa** (API keys): busque certificados por `parsed.names`, `parsed.subject.organization` ou por um `fingerprint_sha256` específico e depois pivote para todo host que serve aquele certificado.
- Cruze múltiplos índices (`certspotter`, Google CT, `chaos`) - nenhum log isolado é completo.
- **Wildcards** (`*.corp.example.com`) revelam o esquema de nomes interno mesmo quando cada host resolve em privado; use-os para semear palpites direcionados (`grafana.corp`, `ci.corp`, `vault.corp`).

#### SAN/CN do certificado TLS

- **Expansão de SAN**: um certificado costuma listar vários hostnames (marketing + api + admin + interno) - extraia cada SAN, não só o nome consultado.
- **Pivô por certificado compartilhado**: o mesmo fingerprint servido em múltiplos IPs amarra assets dispersos a um dono.
- **Pivô por issuer/org**: certificados que compartilham `subject.organization`/`organizationalUnit` geralmente pertencem ao mesmo alvo.
- **Leitura ativa** captura nomes nunca submetidos a CT público: `echo | openssl s_client -connect HOST:443 -servername HOST 2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative Name'`
- **Sinal de vazamento interno**: SANs como `localhost`, `*.internal`, `*.svc.cluster.local`, `*.local` ou nomes no estilo RFC1918 num certificado público expõem a nomenclatura interna e às vezes serviços internos expostos publicamente.

#### DNS passivo

- Resolva cada nome (A/AAAA/CNAME) para frente; guarde as cadeias CNAME - elas revelam provedores terceiros e CDNs.
- **DNS reverso (PTR)** nos IPs descobertos traz à tona hostnames co-localizados.
- **DNS histórico/passivo** (SecurityTrails, VirusTotal, `chaos`, provedores de passivedns) recupera nomes que não resolvem mais mas podem ainda frontar infra viva.

#### ASN e faixas de IP

- Mapeie um IP conhecido para seu ASN e netblock: `whois -h whois.cymru.com " -v <IP>"` ou uma consulta BGP/ASN.
- Se a organização tem ASN próprio, enumere todos os prefixos anunciados e trate-os como assets candidatos.
- Para alvos em cloud o IP pertence ao provedor, não à organização - pivote por cert/vhost em vez de netblock.

### Ferramental recomendado

Estas ferramentas estão disponíveis no sandbox e são amigáveis a pipeline com saída JSON:

- **`subfinder`** - agregação passiva de subdomínios em muitas fontes, incl. CT: `subfinder -d example.com -all -recursive -silent -oJ -o subs.jsonl`
- **`httpx`** - sondagem de hosts vivos e captura de cert/SAN numa passada: `httpx -l hosts.txt -tls-grab -json` (veja a metodologia).
- **`naabu`** - varredura de portas para serviços não-HTTP: `naabu -list hosts.txt -top-ports 100 -verify -silent`
- **`curl` + `jq`** - consultas JSON diretas ao **crt.sh** para CT (sem key) e a outras APIs de índice.
- **`openssl s_client`** - leitura ativa do certificado de um host vivo para extrair SANs/CN.
- **`dig`** / **`nslookup`** - resolução direta/reversa (PTR) e cadeias CNAME.
- **`whois`** - consultas de ASN/netblock (ex.: `whois -h whois.cymru.com`).

Resultados de fontes cruzadas - CT + DNS passivo + `subfinder` juntos superam qualquer fonte isolada. Se precisar de uma ferramenta que não está instalada, instale no sandbox em runtime.

### Técnicas centrais

#### Expansão iterativa da semente

Cada novo nome, resultado PTR, alvo de CNAME e SAN de certificado vira semente nova. Repita CT → extração de SAN → DNS passivo → expansão de ASN/faixa até o conjunto de assets parar de crescer.

#### Pivô por fingerprint de certificado

Busque no Censys/Shodan pelo `fingerprint_sha256` de um certificado para achar todo outro host que apresenta o mesmo certificado - o vínculo cross-asset mais forte para amarrar aquisições e infra de sombra ao alvo.

#### Inferência de convenção de nomenclatura

SANs wildcard e hostnames observados expõem o esquema de nomes da organização; gere candidatos direcionados a partir dele (`<service>.<env>.example.com`) em vez de brute force cego.

#### Descoberta IP-first

Para faixas do ASN, varra IPs diretamente com `naabu`/`httpx` e leia os certificados servidos (`httpx -tls-grab`, ou `openssl s_client`) para achar serviços sem nenhum nome DNS.

### Técnicas avançadas

- **Coleta ativa de SAN** em faixas inteiras com `httpx -tls-grab` (ou `openssl s_client`) recupera hostnames internos nunca registrados em CT público.
- **Hash de favicon e de resposta** (`httpx -favicon`, pivô por hash no Shodan) agrupa instâncias do mesmo app sob hostnames não relacionados.
- **Diferenciais de vhost**: sonde um único IP com vários valores de `Host:` para desmascarar apps co-localizados atrás de um endereço.
- **Diff de CT/DNS histórico** destaca certificados recém-emitidos e hosts que acabaram de aparecer - alto sinal para deploys novos ou mal configurados.

### Consolidação e sondagem

1. **Deduplique** nomes e IPs num inventário único; registre a(s) fonte(s) de cada asset para confiança.
2. **Sonde hosts vivos** com `httpx`, capturando status/title/tech/server e SANs de certificado numa passada - cada SAN coletado volta como semente nova:
   `httpx -l hosts.txt -sc -title -server -td -tls-grab -json -o assets.jsonl`
3. **Classifique** os assets por função a partir de sinais de title/tech/path: app, API, marketing, auth, CI/CD, observabilidade, storage, admin, VCS, mail. Agrupe por papel, não por produto específico.
4. **Varra portas** dos hosts interessantes com `naabu` em busca de serviços não-HTTP (bancos, caches, brokers, portas de gerência).
5. **Priorize** por exposição e valor, e entregue cada achado à skill especialista certa:
   - Dashboards expostos / debug / observabilidade / vazamento de metadados → `information_disclosure`
   - Painéis de login/admin com credencial default ou fraca → `weak_password_detection`
   - DNS dangling / recursos de provedor não reivindicados → `subdomain_takeover`
   - Consoles cloud/superfícies de metadados → `aws` / `gcp` / `kubernetes`

### Metodologia de teste

1. **Semente** - domínios, nomes de organização/razão social, IPs conhecidos, domínios de email, org no host de código
2. **Certificate transparency** - puxe todos os certificados registrados por domínio semente e nome de organização (crt.sh, Censys/Shodan)
3. **Extração de SAN/CN** - parseie cada Subject CN e SAN com `httpx -tls-grab` (ou `openssl s_client`); cada nome novo é semente nova
4. **DNS passivo** - resolva direto e reverso com `dig`; colha registros históricos
5. **Mapeamento de ASN/IP** - `whois` no netblock/ASN para expandir as faixas da organização e depois varrer por hosts vivos
6. **Pivô TLS ativo** - `httpx -tls-grab` em IPs/portas vivos para capturar SANs ausentes do CT público
7. **Consolidar e sondar** - deduplique, sonde com `httpx`, classifique e encaminhe aos especialistas

### Validação

1. Confirme que cada asset descoberto realmente resolve e serve conteúdo (resultado vivo do `httpx`, não só um hit passivo)
2. Atribua os assets ao alvo por org de certificado correspondente, fingerprint de certificado compartilhado ou DNS sob um domínio semente
3. Deduplique aliases de vhost e edges de CDN até origens distintas, para não inflar a superfície
4. Registre a procedência (qual fonte gerou cada asset) para reprodutibilidade

### Falsos positivos

- Hostnames de CDN/edge e nomes default de provedor que não pertencem à organização
- Vizinhos de shared hosting no mesmo IP (co-tenancy de vhost, não asset do alvo)
- Entradas de DNS histórico obsoletas apontando para infraestrutura já reatribuída
- Hostnames implícitos por certificado wildcard que nunca resolvem nem servem conteúdo

### Impacto

- Superfície de ataque expandida: hosts esquecidos, de staging e com nome interno que o brute force não pega
- Descoberta de serviços mal configurados ou sem autenticação expostos por hostnames internos vazados
- Atribuição de infra de sombra, aquisições e domínios irmãos ao alvo
- Um inventário priorizado e classificado que alimenta toda skill especialista downstream

### Dicas de operador

1. Faça o pipeline em loop - cada SAN, PTR e alvo de CNAME é semente nova até o conjunto convergir.
2. crt.sh é a fonte mais barata de alto rendimento (sem key); Censys/Shodan acrescentam pivô por fingerprint de certificado e por vhost quando há keys.
3. Sempre capture o certificado de hosts vivos com `httpx -tls-grab` (ou `openssl s_client`) - SANs ativos pegam hostnames internos nunca enviados a CT público.
4. SANs com cara de interno (`*.internal`, `*.svc.cluster.local`, nomes de staging) são as pistas de maior sinal.
5. SANs wildcard revelam convenções de nomenclatura - semeie palpites direcionados em vez de brute force cego.
6. Agrupe por função, não por nome de produto, para o fluxo generalizar a qualquer serviço exposto.
7. Mantenha saída JSON do começo ao fim para os estágios encadearem limpo (`subfinder` → `dig` → `httpx` → `naabu`).

### Resumo

Descoberta passiva ampla - CT + pivô por SAN de TLS + DNS passivo + mapeamento de ASN/IP, em loop até convergir - acha os assets que o brute force perde, especialmente serviços com nome interno e hosts esquecidos vazados por certificados. Monte o inventário com `subfinder`, `httpx`, `naabu` e consultas de CT/DNS/certificado, sonde e classifique de forma genérica, e encaminhe cada asset interessante à skill especialista da sua classe.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
