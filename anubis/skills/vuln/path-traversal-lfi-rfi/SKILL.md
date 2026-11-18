---
name: path-traversal-lfi-rfi
description: Teste de path traversal e inclusão de arquivo para acesso a arquivo local/remoto e execução de código
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/path_traversal_lfi_rfi.md
---

# Path Traversal / LFI / RFI

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de path traversal e inclusão de arquivo para acesso a arquivo local/remoto e execução de código

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Tratamento inadequado de caminho de arquivo e inclusão dinâmica permitem exposição de arquivos sensíveis, vazamento de config/código-fonte, pivôs de SSRF e execução de código. Trate todo caminho, nome e scheme influenciado pelo usuário como não confiável; normalize e vincule a uma allowlist, ou elimine o controle do usuário por completo.

### Superfície de ataque

**Path traversal**
- Leia arquivos fora das raízes pretendidas via `../`, codificação, brechas de normalização

**Local File Inclusion (LFI)**
- Inclua arquivos do servidor em interpretadores/templates

**Remote File Inclusion (RFI)**
- Inclua recursos remotos (HTTP/FTP/wrappers) para execução de código

**Extração de arquivo compactado**
- Zip Slip: escrita fora do diretório alvo no unzip/untar

**Divergências de normalização**
- Diferenças entre servidor/proxy (alias/root do nginx, decoders upstream)
- Caminhos específicos de SO: separadores Windows, nomes de dispositivo, UNC, caminhos NT, alternate data streams

### Alvos de alto valor

**Unix**
- `/etc/passwd`, `/etc/hosts`, `.env`/`config.yaml` da aplicação
- Chaves SSH, credenciais de cloud, configs/logs de serviço

**Windows**
- `C:\Windows\win.ini`, IIS/web.config, configs em programdata, logs da aplicação

**Aplicação**
- Templates de código-fonte e server-side includes
- Segredos em dumps de env, caches de framework

### Reconhecimento

#### Mapa da superfície

- Params HTTP: `file`, `path`, `template`, `include`, `page`, `view`, `download`, `export`, `report`, `log`, `dir`, `theme`, `lang`
- Pipelines de upload e conversão: renderizadores de imagem/PDF, geradores de thumbnail, conversores de office
- Endpoints de extração de arquivo compactado e jobs em background; importações com ZIP/TAR/GZ/7z
- Renderização de template server-side (PHP/Smarty/Twig/Blade), templates de e-mail, temas/plugins de CMS
- Proxies reversos e servidores de arquivo estático (nginx, CDN) na frente dos handlers da app

#### Sondas de capacidade

- Base de path traversal: `../../etc/hosts` e `C:\Windows\win.ini`
- Codificações: `%2e%2e%2f`, `%252e%252e%252f`, `..%2f`, `..%5c`, UTF-8 misto (`%c0%2e`), pontos e barras Unicode
- Testes de normalização: `..../`, `..\\`, `././`, segmentos com ponto final/duplo ponto final; decodificação repetida
- Aceitação de caminho absoluto: `/etc/passwd`, `C:\Windows\System32\drivers\etc\hosts`
- Divergência de servidor: `/static/..;/../etc/passwd` ("..;"), barras codificadas (`%2F`), dupla decodificação via upstream

### Canais de detecção

#### Direto

- O body da resposta revela o conteúdo do arquivo (texto, binário, base64)
- Páginas de erro ecoam caminhos reais

#### Baseado em erro

- Mensagens de exceção expõem caminhos canonizados ou warnings de `include()` com localizações reais do filesystem

#### OAST

- RFI/LFI com wrappers que disparam buscas de saída (HTTP/DNS) para confirmar inclusão/execução

#### Efeitos colaterais

- A extração de arquivo compactado grava arquivos inesperadamente fora do alvo
- Verifique com listagem de diretório ou leituras subsequentes

### Vulnerabilidades principais

#### Bypasses de path traversal

**Codificações**
- URL-encoding simples/duplo, caixa mista, UTF-8 overlong, UTF-16, excentricidades de normalização de caminho

**Separadores mistos**
- `/` e `\\` no Windows; diferenças de colapso de `//` e `\\\\` entre frameworks

**Truques com ponto**
- `....//` (colapso de duplo ponto), pontos finais (Windows), barras finais, extensão válida anexada

**Injeção de caminho absoluto**
- Contorne os joins fornecendo um caminho com raiz

**Divergência de alias/root**
- alias do nginx sem barra final com location aninhada permite que `../` escape
- Tente `/static/../etc/passwd` e variantes com ";" (`..;`)

**Decodificação upstream vs backend**
- Proxies/CDNs decodificando `%2f` de forma diferente; teste dupla decodificação e pontos codificados

#### Wrappers e técnicas de LFI

**Wrappers PHP**
- `php://filter/convert.base64-encode/resource=index.php` (lê o código-fonte)
- `zip://archive.zip#file.txt`
- `data://text/plain;base64`
- `expect://` (se habilitado)

**Envenenamento de log/sessão**
- Injete payloads PHP/templating em logs de acesso/erro ou arquivos de sessão e depois os inclua

**Nomes temporários de upload**
- Inclua arquivos temporários de upload antes da realocação; corra com os scanners

**Proc e caches**
- `/proc/self/environ` e caches específicos de framework para segredos legíveis

**Truques legados**
- Truncamento por byte nulo (`%00`) em stacks antigas; truncamento por tamanho de caminho

#### Template engines

- include/require PHP; Smarty/Twig/Blade com nomes de template dinâmicos
- Java/JSP/FreeMarker/Velocity; engines ejs/handlebars/pug do Node.js
- Procure resolução dinâmica de template a partir de entrada do usuário (theme/lang/template)

#### Condições de RFI

**Requisitos**
- Inclusões remotas (`allow_url_include`/`allow_url_fopen` no PHP)
- Fetchers customizados que fazem eval/executam o conteúdo recuperado
- Pontes SSRF-para-execução

**Handlers de protocolo**
- http, https, ftp; stream handlers específicos da linguagem

**Exploração**
- Hospede um payload mínimo que prove execução de código
- Prefira beacons OAST ou saída determinística a shells pesados
- Encadeie com upload ou envenenamento de log quando inclusões remotas estiverem desabilitadas

#### Extração de arquivo compactado (Zip Slip)

- Arquivos dentro do compactado contendo `../` ou caminhos absolutos escapam do diretório de extração alvo
- Teste múltiplos formatos: zip/tar/tgz/7z
- Verifique o tratamento de symlink e a canonização de caminho antes da escrita
- Impacto: sobrescrever config/templates ou soltar webshells em diretórios servidos

### Metodologia de teste

1. **Inventarie operações de arquivo** - Downloads, previews, templates, logs, export/import, engines de relatório, uploads, extratores de arquivo compactado
2. **Identifique joins de entrada** - Junções de caminho (base + usuário), cargas de include/require/template, fetchers de recurso, destinos de extração de arquivo compactado
3. **Sonde a normalização** - Separadores, codificações, dupla decodificação, caixa, pontos/barras finais
4. **Compare comportamentos** - Comportamento do servidor web vs da aplicação
5. **Escale** - De exposição (leitura) para influência (escrita/extração/inclusão), depois para execução (cadeias de wrapper/engine)

### Validação

1. Mostre uma leitura mínima com traversal provando acesso fora da raiz (ex.: `/etc/hosts`) com um controle dentro da raiz no mesmo endpoint
2. Para LFI, demonstre a inclusão de um arquivo local benigno ou saída inofensiva de wrapper (base64 de index.php via `php://filter`)
3. Para RFI, prove a busca remota por OAST ou saída controlada; evite payloads destrutivos
4. Para Zip Slip, crie um compactado com entradas `../` e mostre a escrita fora do alvo (ex.: arquivo marcador lido de volta)
5. Forneça caminhos de arquivo antes/depois, requisições exatas e hashes/tamanhos de conteúdo para reprodutibilidade

### Falsos positivos

- Caminhos virtuais dentro da app que não mapeiam para o filesystem; conteúdo vem de stores seguros (DB/object storage)
- Caminhos canonizados restritos a uma allowlist/raiz após a normalização
- Wrappers desabilitados e inclusões usando apenas templates constantes
- Extratores de arquivo compactado que sanitizam caminhos e impõem diretórios de destino

### Impacto

- Exposição de configuração/código-fonte sensível → comprometimento de credenciais e chaves
- Execução de código via inclusão de conteúdo controlado pelo atacante ou templates sobrescritos
- Persistência via arquivos soltos em diretórios servidos; movimento lateral via segredos revelados
- Impacto de supply chain quando engines de relatório/template executam arquivos influenciados pelo atacante

### Dicas de especialista

1. Compare content-length/ETag quando o conteúdo for mascarado; leia arquivos canônicos pequenos (hosts) para evitar ruído
2. Teste proxy/CDN e app separadamente; a ordem de decodificação/normalização difere, sobretudo para codificações `%2f` e `%2e`
3. Para LFI, prefira probes `php://filter` em base64 a payloads destrutivos; enumere logs e sessões legíveis
4. Valide o código de extração com arquivos compactados sintéticos; inclua symlinks e cadeias profundas de `../`
5. Use PoCs mínimos e evidência forte (hashes, caminhos). Evite DoS ruidoso contra filesystems

### Resumo

Elimine caminhos controlados pelo usuário onde for possível. Caso contrário, resolva para caminhos canônicos e imponha allowlists, proíba schemes remotos e trave interpretadores e extratores. Normalize de forma consistente na fronteira mais próxima do IO.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
