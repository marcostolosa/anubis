---
name: insecure-file-uploads
description: Seguranca de upload no pipeline inteiro - bypass de extensao e MIME, polyglot, web shell, XSS por SVG/HTML, zip slip, abuso de conversor e de storage presigned
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Insecure File Uploads

> Uso autorizado apenas. Nada aqui vale fora do escopo e das regras de engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo, voce para na hora.

## Quando usar
Use sempre que a aplicacao aceita arquivo do usuario. Toda superficie de upload nasce de alto
risco porque pode terminar em RCE no servidor, XSS armazenado, distribuicao de malware, tomada
de storage ou DoS. Na stack moderna o arquivo nao fica parado num diretorio: ele sobe direto
pra nuvem por URL presigned, passa por processador em background (thumbnailer, antivirus,
conversor) e e entregue por CDN. Autorizacao e validacao precisam se sustentar em cada etapa,
nao so no ingress. Pensa no pipeline inteiro, do cliente ate a entrega, porque a falha
geralmente mora na junta entre dois componentes que confiam um no outro.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo valido (``anubis.guard.scope``). Confirme que o alvo esta
  in-scope antes de tocar em qualquer coisa.
- Sandbox de pe e proxy de evidencia capturando os pares request/response.
- Perfil de ruido e budget definidos. Mantenha PoC minimo: SVG ou HTML minusculo, one-liner
  PHP/ASP/JSP so onde fizer sentido, e nada de zip bomb ou payload destrutivo solto. Toda prova
  deve ser reversivel e marcada com canary.

## Procedimento
O trabalho e mapear o pipeline e descobrir onde a validacao realmente roda, porque quase sempre
ela roda cedo demais ou no lugar errado. Localize os endpoints e campos (`upload`, `file`,
`avatar`, `attachment`, `import`, `media`, `document`, `template`, `photo`, `logo`). Nos fluxos
presigned, ache os parametros que o atacante controla (`key`, `bucket`, `acl`, `Content-Type`,
`Content-Disposition`, `x-amz-meta-*`, `success_action_redirect`, a policy e a assinatura). Em
API resumivel (create/init -> chunk -> complete/finalize) teste se da pra trocar metadado e
header no finalize, porque a validacao pesada quase sempre roda so no init e o complete confia
cego. Colete baseline de upload legitimo (URL e headers resultantes) e sonde a capacidade: suba
um arquivo pequeno de cada tipo e faca diff do `Content-Type`, do `Content-Disposition` e do
`X-Content-Type-Options` no download. Compare magic byte contra extensao. Teste se SVG e HTML
renderizam inline ou baixam como attachment, porque e isso que decide se o XSS dispara.

### Para onde o arquivo consegue executar

**No servidor.** Web shell quando a linguagem e interpretada no diretorio de destino e o arquivo
e alcancavel por URL (PHP, ASP/ASPX, JSP, CGI). Upload de config ou handler para habilitar
execucao mesmo sem a linguagem rodar por padrao: `.htaccess` com `AddType application/x-httpd-php
.xyz` ou `AddHandler`, `.user.ini` com `auto_prepend_file` no PHP-FPM, `web.config` com handler
no IIS. E avaliacao de template ou de script durante a conversao: ImageMagick e GraphicsMagick
(delegate de SVG/PS/EPS, o classico ImageTragick), Ghostscript, LibreOffice headless, FFmpeg
(SSRF e leitura de arquivo via playlist e protocolo `concat:`/`subfile:`), e parsing de metadado
no ExifTool (DjVu, o CVE do campo de anotacao que levava a RCE). Pandoc e engines de template de
documento entram na mesma familia.

**No cliente.** XSS armazenado via SVG com handler `onload`/`onerror` ou `<script>` servido como
`image/svg+xml` ou `text/html`; arquivo HTML com script; JavaScript dentro de PDF aberto no
viewer embutido; macro de Office renderizada por visualizador. Tudo isso so dispara quando falta
`X-Content-Type-Options: nosniff` ou quando a entrega vem com `Content-Disposition: inline` no
mesmo dominio da sessao. Se o arquivo sai de um dominio de sandbox separado, o impacto cai.

### Familias de payload

Web shell comeca por polyglot: GIF que abre com `GIF89a` seguido de `<?php system($_GET['c']); ?>`,
ou PDF/JPEG com o header valido e o codigo colado depois, pra checar se o servidor inspeciona
conteudo de verdade ou so olha a extensao. Spoofing de magic byte (header de imagem valido,
`image/png` no boundary, corpo com script) testa a mesma coisa pelo outro lado. Nas extensoes,
tente dupla (`avatar.jpg.php`, `report.pdf.html`), extensao alternativa que o handler ainda
mapeia (`.php5`, `.phtml`, `.phar`, `.pht`, `.asa`, `.cer`, `.shtml`), caixa mista (`.pHp`,
`.PhAr`), ponto e espaco no final (`shell.php.`, `shell.php `, `shell.php%20`,
`shell.php%00.jpg`) e `file..png`. Em arquivo compactado: zip slip com `../../` nas entradas
(path traversal na extracao), symlink apontando pra fora do diretorio, zip aninhado e zip bomb
pra esgotar processador (sempre com teto estrito e combinado). No toolchain de conversao, os
vetores legados de ImageMagick/GraphicsMagick (SVG, PS e EPS craftados, mitigados por
`policy.xml`), Ghostscript com operador de arquivo (`%pipe%`, `.libfile`) e os bugs de parsing
de metadado do ExifTool. No cloud storage, o fluxo presigned deixa controlar
`Content-Type`/`Content-Disposition` (defina `text/html` ou `image/svg+xml` pra forcar render
inline), ACL `public-read` ampla demais, injecao de chave de objeto por prefixo controlado
(subir pra fora da pasta do usuario) e reuso da URL assinada por outro principal.

### Tecnicas avancadas e bypasses

Em multipart resumivel, altere o metadado entre init e complete e troque o ultimo chunk no
finalize, porque a validacao morreu no init. Em nome e caminho, use homoglifo Unicode, nome de
dispositivo reservado no Windows (`CON`, `PRN`, `NUL`, `LPT1`), truncamento por byte nulo em
stack legada e colisao case-insensitive que sobrescreve arquivo de outro usuario. Em corrida de
processamento, peca o arquivo logo depois do upload e antes de o AV ou o CDR terminarem,
alargando a janela com conversao pesada ou arquivo grande (classico TOCTOU: a shell existe por
alguns segundos antes de ser higienizada ou renomeada). Abuse de metadado com bloco EXIF, XMP ou
IPTC grande demais ou com payload em propriedade de documento (`<?php ?>` no campo de comentario
de um JPEG que depois e servido como `.php`). Em headers, force render inline combinando
`Content-Type` ativo com `Content-Disposition: inline` e envenene cache de CDN com chave sem
`Vary`. As brechas de validacao mais comuns: checagem so no cliente (contorne direto no proxy),
confianca cega no MIME que veio do boundary multipart, allowlist de extensao sem inspecao de
conteudo, dotfile oculto que escapa do filtro, e divergencia entre `name`, `filename` e `path`
com o servidor dando precedencia ao ultimo parametro (parameter pollution no multipart).
Contexto que sempre vale olhar: editor de rich text (como sanitiza e com que header entrega),
SDK mobile que manda MIME fora do padrao e o servidor confia, e fluxo serverless/CDN que delega
a decisao de seguranca pro frontend.

### Fluxo e validacao

Ordem pratica: mapeie o pipeline (cliente -> ingress -> storage -> processador -> entrega)
anotando onde tem validacao e onde tem auth; identifique tipo permitido, limite de tamanho e
quem entrega o conteudo de volta (mesmo dominio ou sandbox); colete baseline; exercite as
familias de bypass (extensao, MIME/content-type, magic byte, polyglot, metadado, estrutura de
compactado); e valide se o conteudo consegue executar no servidor ou no cliente.

Pra validar: demonstre execucao ou renderizacao de conteudo ativo (web shell alcancavel
respondendo, ou SVG/HTML rodando JS ao ser visualizado), mostre o bypass de filtro com
evidencia na recuperacao, prove a fraqueza de header (render inline sem `nosniff` e sem
attachment, no mesmo dominio da sessao) e mostre a corrida ou a brecha de pipeline (acesso
antes do AV/CDR, extracao fora do diretorio previsto). Sempre capture os headers da resposta de
download e o MIME final, porque e exatamente isso que decide o comportamento do navegador.
Jogue fora como falso positivo: upload que nunca e servido de volta ou que sempre sai como
attachment com `nosniff` estrito; conversor em sandbox travado sem IO externo nem engine de
script; e AV/CDR que bloqueia e poe em quarentena, tornando o acesso pre-varredura impossivel
por design.

## Evidência a capturar
- Par request/response do upload e do acesso subsequente (verbatim do proxy), com os headers de
  download e o MIME final.
- A prova de execucao ou renderizacao (web shell respondendo, JS executado a partir de SVG/HTML,
  com canary) ou da brecha de pipeline (extracao fora do alvo, acesso antes da varredura).
- PoC minimo e passos exatos de reproducao.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidencia vinculada. Upload so vira falha quando o conteudo ativo chega a executar ou a ser
renderizado, ou quando o pipeline permite sobrescrita e escape comprovados. Capacidade de subir
arquivo, por si so, nao e o achado.
