---
name: information-disclosure
description: Teste de information disclosure cobrindo mensagens de erro, endpoints de debug, vazamento de metadados e exposição de código-fonte
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/information_disclosure.md
---

# Information Disclosure

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de information disclosure cobrindo mensagens de erro, endpoints de debug, vazamento de metadados e exposição de código-fonte

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Vazamentos de informação aceleram a exploração revelando código, configuração, identificadores e fronteiras de confiança. Trate cada byte de resposta, artefato e header como inteligência em potencial. Minimize, normalize e limite a exposição em todos os canais.

### Superfície de ataque

- Erros e páginas de exceção: stack traces, caminhos de arquivo, SQL, versões de framework
- Tooling de debug/dev alcançável em produção: debuggers, profilers, feature flags
- Artefatos de DVCS/build e arquivos temporários/de backup: .git, .svn, .hg, .bak, .swp, compactados
- Configuração e segredos: .env, phpinfo, appsettings.json, manifestos Docker/K8s
- Schemas de API e introspecção: OpenAPI/Swagger, introspecção GraphQL, reflection gRPC
- Bundles do cliente e source maps: maps de webpack/Vite, env embutido, `__NEXT_DATA__`, JSON estático
- Headers e metadados de resposta: Server/X-Powered-By, tracing, ETag, Accept-Ranges, Server-Timing
- Superfícies de storage/exportação: buckets públicos, URLs assinadas, endpoints de export/download
- Observabilidade/admin: /metrics, /actuator, /health, UIs de tracing (Jaeger, Zipkin), Kibana, UIs admin
- Listagem e indexação de diretório: autoindex, sitemap/robots revelando rotas ocultas

### Superfícies de alto valor

#### Erros e exceções

- Erros de SQL/ORM: revelam nomes de tabela/coluna, DBMS, fragmentos de query
- Stack traces: caminhos absolutos, nomes de classe/método, versões de framework, e-mails de desenvolvedor
- Sondas de template engine: `{{7*7}}`, `${7*7}` identificam a stack de templating
- Parsers JSON/XML: divergências de tipo vazam nomes internos de modelo

#### Modos de debug e env

- Páginas de debug: Django DEBUG, Laravel Telescope, páginas de erro do Rails, debugger Flask/Werkzeug, customErrors Off do ASP.NET
- Endpoints de profiler: `/debug/pprof`, `/actuator`, `/_profiler`, APIs `/debug` customizadas
- Toggles de feature/config expostos em JS ou headers

#### DVCS e backups

- DVCS: `/.git/` (HEAD, config, index, objects), `.svn/entries`, `.hg/store` → reconstruir código-fonte e segredos
- Backups/temporários: `.bak`/`.old`/`~`/`.swp`/`.swo`/`.tmp`/`.orig`, dumps de banco, deploys zipados
- Artefatos de build: artefatos de dist contendo `.map`, prints de env, URLs internas

#### Configs e segredos

- Clássicos: web.config, appsettings.json, settings.py, config.php, phpinfo.php
- Contêineres/cloud: Dockerfile, docker-compose.yml, manifestos Kubernetes, tokens de service account
- Credenciais e connection strings; hosts e portas internos; segredos de JWT

#### Schemas de API e introspecção

- OpenAPI/Swagger: `/swagger`, `/api-docs`, `/openapi.json` - enumere operações ocultas/privilegiadas
- GraphQL: introspecção habilitada; sugestões de campo; exposição de erro via campos inválidos
- gRPC: server reflection expondo serviços/mensagens

#### Bundles e maps do cliente

- Source maps (`.map`) revelam código original, comentários e lógica interna
- Vazamento de env no cliente: variáveis `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`; segredos embutidos
- `__NEXT_DATA__` e JSON pré-buscado podem incluir IDs internos, flags ou PII

#### Headers e metadados de resposta

- Fingerprint: Server, X-Powered-By, X-AspNet-Version
- Tracing: X-Request-Id, traceparent, Server-Timing, headers de debug
- Oracles de cache: ETag/If-None-Match, Last-Modified/If-Modified-Since, Accept-Ranges/Range

#### Storage e exportações

- Object storage público: blobs S3/GCS/Azure com ACL legível por todos ou chaves adivinháveis
- URLs assinadas: longevas, com escopo fraco, reutilizáveis entre tenants
- Endpoints de export/relatório devolvendo conjuntos de dados de terceiros ou campos sem filtro

#### Observabilidade e admin

- Métricas: Prometheus `/metrics` expondo hostnames internos, argumentos de processo
- Health/config: `/actuator/health`, `/actuator/env`, endpoints de info do Spring Boot
- UIs de tracing: Jaeger/Zipkin/Kibana/Grafana expostos sem autenticação

#### Sinais cross-origin

- Vazamento de referrer: política de referrer ausente/fraca levando a vazamento de path/query/token para terceiros
- CORS: Access-Control-Allow-Origin/Expose-Headers permissivos demais revelando dados cross-origin; formato dos erros de preflight

#### Metadados de arquivo

- EXIF, propriedades de PDF/Office: autores, caminhos, versões de software, timestamps, objetos embutidos

#### Cloud storage

- S3/GCS/Azure: listagem anônima desabilitada mas leitura de objeto permitida; headers de metadados vazam identificadores de dono/projeto
- URLs pré-assinadas: audience não vinculada; observe escopo de chave e tempo de vida nos parâmetros da URL

### Vulnerabilidades principais

#### Oracles diferenciais

- Compare dono vs não-dono vs anônimo para o mesmo recurso
- Acompanhe: status, tamanho, ETag, Last-Modified, Cache-Control
- HEAD vs GET: diferenças apenas de header podem confirmar existência
- Requisições condicionais: comportamentos 304 vs 200 vazam existência/estado

#### CDN e chaves de cache

- Caches agnósticos à identidade: chaves de CDN/proxy sem headers de Authorization/tenant
- Vary mal configurado: vary por user-agent/idioma sem vary por auth vaza conteúdo
- 206 partial content + caches obsoletos vazam fragmentos de objeto

#### Espelhamento entre canais

- Hardening inconsistente entre REST, GraphQL, WebSocket e gRPC
- SSR vs CSR: páginas renderizadas no servidor omitem campos enquanto a API JSON os inclui

### Rubrica de triagem

- **Crítico**: Exposição direta de segredos que dão controle privilegiado amplo, com uso bem-sucedido validado quando seguro
- **Alto**: Exposição direta de dados altamente sensíveis, dados entre tenants, ou credenciais com acesso sério demonstrado
- **Médio**: Acesso não autorizado a um conjunto limitado de dados genuinamente restritos, ou uma cadeia totalmente validada da exposição até uma consequência concreta de segurança
- **Baixo**: Exposição não autorizada limitada, de sensibilidade modesta e sem consequência direta séria
- **Informativo / não reportar**: Dados públicos ou de cliente por intenção, headers genéricos, nomes internos ou endereços privados, versões sem exploit alcançável, e source maps ou diagnósticos que não expõem segredos nem código-fonte restrito

Não atribua Confidentiality Low só porque a informação ajuda no reconhecimento. CVSS C:L exige acesso real a informação restrita. Se um caminho, hostname, versão, source map, schema ou valor de debug apenas sugere uma possível segunda vulnerabilidade, ou valide a cadeia completa e pontue o resultado demonstrado, ou deixe C:N e omita o relatório da vulnerabilidade.

### Cadeias de exploração

#### Extração de credencial
- Dumps de DVCS/config expondo segredos (DB, SMTP, JWT, cloud)
- Chaves → acesso ao control plane da cloud

#### Versão para CVE
1. Derive versões precisas de componente a partir de headers/erros/bundles
2. Mapeie para CVEs conhecidas e confirme a alcançabilidade
3. Execute prova mínima mirando o componente exposto

#### Divulgação de caminho para LFI
1. Caminhos de stack traces/templates revelam o layout do filesystem
2. Use LFI/traversal para buscar config/chaves

#### Schema para bypass de autenticação
1. O schema revela campos/endpoints ocultos
2. Tente requisições com esses campos; confirme a ausência de autorização

### Metodologia de teste

1. **Monte o mapa de canais** - Web, API, GraphQL, WebSocket, gRPC, mobile, jobs em background, exportações, CDN
2. **Estabeleça um harness de diff** - Compare dono vs não-dono vs anônimo; normalize por status/tamanho do body/ETag/headers
3. **Dispare falhas controladas** - Tipos malformados, valores de borda, parâmetros ausentes, content-types alternativos
4. **Enumere artefatos** - Pastas de DVCS, backups, endpoints de config, source maps, bundles do cliente, docs de API
5. **Correlacione com impacto** - Versões→CVE, caminhos→LFI/RCE, chaves→acesso à cloud, schemas→bypass de autenticação

### Validação

1. Forneça evidência crua (headers/body/artefato) e explique exatamente qual dado foi revelado
2. Determine a intenção: cruze com docs/UX; classifique pela rubrica de triagem
3. Tente exploração mínima e reversível ou apresente uma cadeia concreta passo a passo
4. Mostre reprodutibilidade e o conjunto mínimo de requisições
5. Delimite o escopo (usuário, tenant, ambiente) e a classificação de sensibilidade dos dados
6. Mapeie cada métrica de impacto CVSS não-None para evidência de exposição, modificação ou interrupção real de serviço

### Falsos positivos

- Docs públicos intencionais ou metadados não sensíveis sem caminho de exploit
- Erros genéricos sem detalhe acionável
- Campos redigidos que não alteram os oracles diferenciais
- Banners de versão sem superfície vulnerável exposta e sem cadeia
- Detalhes visíveis só para o dono que não cruzam fronteiras de identidade/tenant

### Impacto

- Exploração acelerada de RCE/LFI/SSRF via versões e caminhos precisos
- Exposição de credencial/segredo levando a comprometimento externo persistente
- Exposição de dados entre tenants via exportações, caches ou URLs assinadas com escopo errado
- Violações de privacidade/regulatórias e vazamento de inteligência de negócio

### Dicas de especialista

1. Comece pelos artefatos (DVCS, backups, maps) antes dos payloads; artefatos rendem mais rápido
2. Normalize as respostas e faça diff por digest para reduzir ruído ao comparar papéis
3. Caçe source maps e JSON de dados do cliente; costumam carregar IDs internos e flags
4. Sonde caches/CDNs em busca de chaves alheias à identidade; verifique se o Vary inclui Authorization/tenant
5. Trate introspecção e reflection como findings de configuração em GraphQL/gRPC
6. Minere os endpoints de observabilidade por último; são ruidosos mas rendem bem em setups mal configurados
7. Encadeie rápido até um risco concreto e pare - a prova deve ser mínima e reversível

### Resumo

Information disclosure é um amplificador. Converta vazamentos em exploits precisos e mínimos ou em riscos arquiteturais claros.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
