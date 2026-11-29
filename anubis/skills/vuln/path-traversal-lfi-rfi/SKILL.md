---
name: path-traversal-lfi-rfi
description: Caminho/scheme controlado pelo usuário chegando ao IO - leitura de arquivo fora da raiz, LFI com wrappers, RFI, zip slip e escalada para execução de código
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Path Traversal / LFI / RFI

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a aplicação usa entrada do usuário para compor um caminho de arquivo ou escolher um
recurso a incluir. Tratamento inadequado leva a leitura de arquivo sensível, vazamento de
config/código, pivô de SSRF e execução de código. Trate todo caminho, nome e scheme
influenciado pelo usuário como não confiável: normalize e vincule a uma allowlist, ou,
melhor ainda, elimine o controle do usuário sobre o caminho por completo.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé com `interactsh-client` (OAST) e proxy de evidência de pé.
- Perfil de ruído/budget definido. Leia arquivos canônicos pequenos (`/etc/hosts`),
  prefira beacons OAST a shells pesados e evite DoS ruidoso contra o filesystem.

## Procedimento
Mapeie primeiro as operações de arquivo e onde a entrada se junta a um caminho. Os
parâmetros típicos são `file`, `path`, `template`, `include`, `page`, `view`, `download`,
`export`, `report`, `log`, `dir`, `theme` e `lang`; além deles, olhe os pipelines de
upload e conversão (renderizadores de imagem/PDF, thumbnails), extratores de arquivo
compactado, renderização de template server-side (PHP/Smarty/Twig/Blade) e os proxies e
servidores de arquivo estático (nginx, CDN) na frente dos handlers da app. Note que a
ordem de decodificação e normalização difere entre proxy/CDN e backend, então teste os
dois separadamente, sobretudo para `%2f` e `%2e`.

Sonde a capacidade com uma base conhecida (`../../etc/hosts`, `C:\Windows\win.ini`) e
então varie as codificações e brechas de normalização: `%2e%2e%2f`, `%252e%252e%252f`,
`..%2f`, `..%5c`, UTF-8 misto (`%c0%2e`), pontos/barras Unicode, colapso de segmento
(`....//`, `..\\`, `././`), ponto/barra finais e decodificação repetida. Teste aceitação
de caminho absoluto (`/etc/passwd`, `C:\...\hosts`) e as divergências de servidor:
`/static/..;/../etc/passwd` (`..;`), barras codificadas e dupla decodificação via
upstream. A detecção vem direto (body revela o arquivo), por erro (exceção ecoa caminho
canônico ou warning de `include()`), por OAST (wrapper remoto dispara busca de saída) ou
por efeito colateral (extração grava fora do alvo, confirmado por leitura subsequente).

### Alvos e bypasses

Em Unix mire `/etc/passwd`, `/etc/hosts`, `.env`/`config.yaml` da app, chaves SSH,
credenciais de cloud e logs de serviço; em Windows, `win.ini`, `web.config`, configs em
programdata e logs da app; na app, templates de código-fonte e segredos em dumps de env e
caches de framework. Os bypasses de traversal se concentram em codificação (URL simples/
dupla, caixa mista, UTF-8 overlong, UTF-16), separadores mistos no Windows e diferenças de
colapso de `//`/`\\`, truques com ponto (`....//`, pontos finais, extensão válida
anexada), injeção de caminho absoluto contornando os joins, e divergência de alias/root
(o alias do nginx sem barra final com location aninhada deixa `../` escapar - tente
`/static/../etc/passwd` e variantes com `..;`).

### LFI, RFI e zip slip

Em LFI, os wrappers PHP são o caminho mais produtivo:
`php://filter/convert.base64-encode/resource=index.php` lê o código-fonte,
`zip://archive.zip#file.txt`, `data://text/plain;base64` e `expect://` (se habilitado).
Quando só há leitura de include, escale por envenenamento de log/sessão (injete payload de
templating em logs de acesso/erro ou arquivos de sessão e depois os inclua), inclusão de
nome temporário de upload antes da realocação (corra com os scanners), e leitura de
`/proc/self/environ` ou caches de framework. Truncamento por byte nulo (`%00`) ainda vale
em stacks antigas. Procure resolução dinâmica de template a partir de entrada do usuário
(theme/lang/template) em PHP include/require, Smarty/Twig/Blade, Java/JSP/FreeMarker/
Velocity e engines ejs/handlebars/pug do Node.

RFI exige inclusões remotas habilitadas (`allow_url_include`/`allow_url_fopen` no PHP) ou
um fetcher customizado que faz eval/executa o conteúdo recuperado, servindo também como
ponte SSRF-para-execução. Hospede um payload mínimo que prove execução, prefira beacon
OAST ou saída determinística a shells pesados, e encadeie com upload ou envenenamento de
log quando inclusões remotas estiverem desabilitadas. Em zip slip, entradas com `../` ou
caminhos absolutos escapam do diretório de extração: teste zip/tar/tgz/7z, verifique o
tratamento de symlink e a canonização antes da escrita, e o impacto vai de sobrescrever
config/templates a soltar webshells em diretórios servidos.

### Fluxo e validação

Ordem prática: inventarie as operações de arquivo; identifique os joins de entrada
(base + usuário, cargas de include/template, fetchers, destinos de extração); sonde a
normalização (separadores, codificações, dupla decodificação, caixa, pontos/barras
finais); compare o comportamento do servidor web vs o da aplicação; e escale de exposição
(leitura) para influência (escrita/extração/inclusão) e então para execução (cadeias de
wrapper/engine).

Para validar, mostre uma leitura mínima com traversal provando acesso fora da raiz
(`/etc/hosts`) e um controle dentro da raiz no mesmo endpoint; para LFI, a inclusão de um
arquivo local benigno ou a saída de `php://filter` (base64 de `index.php`); para RFI, a
busca remota por OAST ou saída controlada, sem payload destrutivo; para zip slip, um
compactado com entradas `../` e a escrita fora do alvo (arquivo marcador lido de volta).
Forneça caminhos antes/depois, as requisições exatas e hashes/tamanhos de conteúdo.
Descarte como falso positivo o caminho virtual que não mapeia para o filesystem (conteúdo
vem de DB/object storage), o caminho canonizado restrito a allowlist/raiz, os wrappers
desabilitados com templates constantes e os extratores que sanitizam caminho e impõem
diretório de destino.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy, com o controle dentro da raiz e a leitura
  com traversal no mesmo endpoint,
- o conteúdo fora da raiz, a saída de `php://filter`, o beacon OAST do RFI ou o arquivo
  marcador escrito fora do alvo no zip slip,
- caminhos antes/depois e hashes/tamanhos para reprodutibilidade.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidência vinculada, escalando de leitura para execução sempre que a cadeia se sustentar
com prova mínima e reversível.
