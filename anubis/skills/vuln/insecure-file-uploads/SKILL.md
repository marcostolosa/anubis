---
name: insecure-file-uploads
description: Segurança de upload ao longo de todo o pipeline - bypass de extensão/MIME, polyglots, web shell, XSS por SVG/HTML, zip slip e abuso de storage presigned
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Insecure File Uploads

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a aplicação aceita arquivos do usuário. Toda superfície de upload é de alto risco
porque pode terminar em RCE no servidor, XSS armazenado, distribuição de malware, tomada
de storage ou DoS. Nas stacks modernas o arquivo passa por upload direto para a nuvem,
processadores em background e CDN, e a autorização e a validação precisam se sustentar em
cada etapa - não só no ingress. Pense sempre no pipeline inteiro, do cliente à entrega.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Mantenha PoCs mínimos (SVG/HTML minúsculo, one-liner
  PHP/ASP só onde fizer sentido) e evite zip bombs e payloads destrutivos fora de controle.

## Procedimento
O trabalho é mapear o pipeline e descobrir onde a validação realmente acontece. Localize
os endpoints e campos (`upload`, `file`, `avatar`, `attachment`, `import`, `media`,
`document`, `template`) e, nos fluxos presigned, os parâmetros que o atacante controla
(`key`, `bucket`, `acl`, `Content-Type`, `Content-Disposition`, `x-amz-meta-*`). Em APIs
resumíveis (create/init -> chunk -> complete/finalize) verifique se metadados e headers
podem ser trocados no final, porque muita validação só roda no init. Capture baselines de
uploads legítimos (URLs e headers resultantes) e sonde a capacidade: envie arquivos
pequenos de cada tipo e faça diff do `Content-Type`, `Content-Disposition` e
`X-Content-Type-Options` no download; compare magic bytes contra extensão; e teste se
SVG/HTML renderiza inline ou baixa como attachment.

### Para onde o arquivo pode executar

**No servidor.** Web shell quando a linguagem é executada no diretório de destino; upload
de config/handler (`.htaccess` com `AddType`/`AddHandler`, `.user.ini` com
`auto_prepend_file` no PHP-FPM, `web.config` no IIS) para habilitar execução; e avaliação
de template/script durante a conversão por ImageMagick, Ghostscript ou ExifTool.

**No cliente.** XSS armazenado via SVG com handlers `onload`/`onerror` servido como
`image/svg+xml` ou `text/html`, arquivo HTML com script, JavaScript em PDF e macros de
office renderizadas por visualizadores - tudo habilitado pela ausência de `nosniff` ou
por `Content-Disposition: inline`.

### Famílias de payload

Web shells partem de polyglots (GIF começando com `GIF89a` seguido de `<?php ... ?>`) e
de spoofing de magic byte (header JPEG válido com script embutido) para checar se o
servidor inspeciona conteúdo ou só a extensão. Nas extensões, tente duplas
(`avatar.jpg.php`, `report.pdf.html`), caixa mista (`.pHp`, `.PhAr`), pontos/espaços
finais e `file..png`. Em arquivos compactados, zip slip (`../../` nas entradas),
symlinks apontando para fora e zips aninhados; zip bombs para esgotar processadores (com
teto estrito). Em toolchain, vetores legados de ImageMagick/GraphicsMagick (SVG/PS/EPS
craftados, mitigáveis por `policy.xml`), Ghostscript com operadores de arquivo
(`%pipe%`) e bugs de parsing de metadados do ExifTool. Em cloud storage, o fluxo
presigned permite controlar `Content-Type`/`Disposition` (defina `text/html` ou
`image/svg+xml` para render inline), ACL `public-read` ampla, injeção de chave de objeto
por prefixo controlado e reuso de URL assinada.

### Técnicas avançadas e bypasses

Em multipart resumível, altere metadados entre init e complete e troque o último chunk no
finalize. Em nome/caminho, use homoglifos Unicode, nomes de dispositivo, truncamento por
byte nulo em stacks legadas e colisões case-insensitive que sobrescrevem arquivos. Em
corridas de processamento, peça o arquivo logo após o upload e antes de o AV/CDR terminar,
alargando a janela com conversões pesadas. Abuse de metadados com blocos EXIF/XMP/IPTC
grandes demais ou payloads em propriedades de documento. Em headers, force render inline
com `Content-Type` + `Content-Disposition: inline` e envenene cache de CDN com chave sem
`Vary`. As brechas de validação mais comuns: checagem só no cliente, confiança cega no
MIME do boundary multipart, allowlist de extensão sem inspeção de conteúdo, dotfiles
ocultos e divergências entre `name`, `filename` e `path` com precedência do último
parâmetro. Contextos a observar: editores de rich text (sanitização e headers de
entrega), SDKs mobile com MIME não padrão em que o servidor confia, e fluxos
serverless/CDN que delegam decisão de segurança ao frontend.

### Fluxo e validação

Ordem prática: mapeie o pipeline (cliente -> ingress -> storage -> processadores ->
entrega) anotando onde há validação e auth; identifique tipos permitidos, limites e quem
entrega o conteúdo; colete baselines; exercite as famílias de bypass (extensão,
MIME/content-type, magic byte, polyglot, metadados, estrutura de compactado); e valide
se o conteúdo consegue executar no servidor ou no cliente.

Para validar, demonstre execução ou renderização de conteúdo ativo (web shell
alcançável, ou SVG/HTML executando JS ao ser visualizado), mostre o bypass de filtro com
evidência na recuperação, prove fraqueza de header (render inline sem `nosniff`/sem
attachment) e mostre a corrida ou brecha de pipeline (acesso antes do AV/CDR, extração
fora do diretório previsto). Sempre capture os headers da resposta de download e o MIME
final, porque é isso que decide o comportamento do navegador. Descarte como falso
positivo o upload que nunca é servido de volta ou sempre sai como attachment com `nosniff`
estrito, o conversor em sandbox travado sem IO externo nem engine de script, e o AV/CDR
que bloqueia e coloca em quarentena tornando o acesso pré-varredura impossível por design.

## Evidência a capturar
- Par request/response do upload e do acesso subsequente (verbatim do proxy), com os
  headers de download e o MIME final,
- a prova de execução/renderização (web shell respondendo, JS executado a partir de
  SVG/HTML) ou da brecha de pipeline (extração fora do alvo, acesso antes da varredura),
- PoC mínimo e passos de reprodução.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidência vinculada. O upload só é falha quando o conteúdo ativo chega a executar ou a ser
renderizado, ou quando o pipeline permite sobrescrita/escape comprovados.
