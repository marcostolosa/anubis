---
name: insecure-file-uploads
description: Teste de segurança de upload de arquivo cobrindo bypass de extensão, manipulação de content-type e path traversal
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/insecure_file_uploads.md
---

# Insecure File Uploads

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança de upload de arquivo cobrindo bypass de extensão, manipulação de content-type e path traversal

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Superfícies de upload são de alto risco: execução no servidor (RCE), XSS armazenado, distribuição de malware, tomada de storage e DoS. As stacks modernas misturam uploads direto para a nuvem, processadores em background e CDNs - a autorização e a validação precisam se sustentar em cada etapa.

### Superfície de ataque

- Uploads web/mobile/API, fluxos presigned direto para a nuvem (S3/GCS/Azure), protocolos resumíveis/multipart (tus, S3 MPU)
- Pipelines de imagem/documento/mídia (ImageMagick/GraphicsMagick, Ghostscript, ExifTool, engines de PDF, conversores de office)
- Importadores admin/bulk, upload de arquivo compactado (zip/tar), upload de relatório/template, rich text com anexos
- Caminhos de entrega: app direto, object storage, CDN, anexos de e-mail, previews/thumbnails

### Reconhecimento

#### Mapa da superfície

- Endpoints/campos: upload, file, avatar, image, attachment, import, media, document, template
- Parâmetros de upload direto para a nuvem: key, bucket, acl, Content-Type, Content-Disposition, x-amz-meta-*, cache-control
- APIs resumíveis: create/init → upload/chunk → complete/finalize; verifique se metadados/headers podem ser alterados no final
- Processadores em background: thumbnails, PDF→imagem, filas de antivírus; identifique timing e transições de status

#### Sondas de capacidade

- Arquivos de sonda pequenos de cada tipo declarado; faça diff do Content-Type, Content-Disposition e X-Content-Type-Options resultantes no download
- Magic bytes vs extensão: headers JPEG/GIF/PNG; divergências revelam dependência de extensão ou de sniffing de MIME
- Sonda SVG/HTML: renderizam inline (text/html ou image/svg+xml) ou baixam (attachment)?
- Sonda de arquivo compactado: zip simples com entradas de path traversal aninhadas e symlinks para detectar as regras de extração

### Canais de detecção

#### Execução no servidor

- Execução de web shell (depende da linguagem), upload de config/handler (.htaccess, .user.ini, web.config) habilitando execução
- Avaliação de template/script pelo lado do interpretador durante a conversão (ImageMagick/Ghostscript/ExifTool)

#### Execução no cliente

- XSS armazenado via SVG/HTML/JS se servido inline sem os headers corretos; JavaScript em PDF; macros de office em visualizadores

#### Header e renderização

- Ausência de X-Content-Type-Options: nosniff habilitando o navegador a fazer sniff para script
- Reflexo de Content-Type do upload vs definido pelo servidor; Content-Disposition: inline vs attachment

#### Efeitos colaterais do processamento

- Corrida ou ausência de AV/CDR; o status do job em background permite acesso antes da varredura terminar; arquivos compactados com senha contornam a varredura

### Payloads centrais

#### Web shells e configs

- PHP: polyglot GIF (começa com GIF89a) seguido de `<?php echo 1; ?>`; coloque onde o PHP é executado
- .htaccess para mapear extensões para código (AddType/AddHandler); .user.ini (auto_prepend/append_file) para PHP-FPM
- Equivalentes ASP/JSP onde houver suporte; web.config do IIS para habilitar execução de script

#### XSS armazenado

- SVG com handlers onload/onerror servido como image/svg+xml ou text/html
- Arquivo HTML com script quando servido como text/html ou sofre sniff por falta de nosniff

#### Polyglots de MIME mágico

- Extensões duplas: avatar.jpg.php, report.pdf.html; caixa mista: .pHp, .PhAr
- Spoofing de magic byte: header JPEG válido seguido de script embutido; verifique se o servidor usa inspeção de conteúdo, não apenas extensões

#### Ataques com arquivos compactados

- Zip Slip: entradas com `../../` para escapar do diretório de extração; symlink no zip apontando para fora do alvo; zips aninhados
- Zip bomb: taxas de compressão extremas para esgotar recursos nos processadores

#### Exploits de toolchain

- Vetores legados de ImageMagick/GraphicsMagick (policy.xml pode mitigar): SVG/PS/EPS craftados invocando comandos externos ou lendo arquivos
- Ghostscript em PDF/PS com operadores de arquivo (%pipe%)
- Bugs de parsing de metadados do ExifTool; campos EXIF/IPTC/XMP excessivamente grandes ou craftados

#### Vetores de cloud storage

- Uploads presigned S3/GCS: o atacante controla Content-Type/Disposition; defina text/html ou image/svg+xml e renderização inline
- ACL public-read ou políticas de bucket permissivas expõem uploads amplamente
- Injeção de chave de objeto via prefixos de caminho controlados pelo usuário
- Reuso de URL assinada e URLs obsoletas; entrega direto do bucket sem attachment + headers nosniff

### Técnicas avançadas

#### Multipart resumível

- Altere metadados entre init e complete (ex.: troque Content-Type/Disposition no finalize)
- Envie chunks benignos, depois troque o último chunk ou complete com outra origem

#### Nome de arquivo e caminho

- Homoglifos Unicode, pontos/espaços finais, nomes de dispositivo, caracteres reservados para contornar validadores
- Truncamento por byte nulo em stacks legadas; caminhos overlong; colisões case-insensitive sobrescrevendo arquivos existentes

#### Corridas de processamento

- Peça o arquivo imediatamente após o upload, mas antes de o AV/CDR terminar
- Dispare conversões pesadas (imagens grandes, PDFs profundos) para alargar a janela de corrida

#### Abuso de metadados

- Blocos EXIF/XMP/IPTC grandes demais para disparar falhas de parser
- Payloads em propriedades de documento de Office/PDF renderizados por visualizadores

#### Manipulação de header

- Force renderização inline com Content-Type + Content-Disposition inline
- Envenenamento de cache via CDN com chaves sem Vary em Content-Type/Disposition

### Técnicas de bypass

#### Brechas de validação

- Checagens só no cliente; confiar em JS/MIME fornecido pelo navegador
- Confiar cegamente nos headers de parte do multipart boundary
- Allowlists de extensão sem inspeção de conteúdo no servidor

#### Truques de evasão

- Extensões duplas, caixa mista, dotfiles ocultos, pontos extras (file..png), caminhos longos com sufixo permitido
- Divergências entre name, filename e path no multipart; parâmetros duplicados e precedência do último parâmetro

### Contextos especiais

#### Editores de rich text

- RTEs permitem upload de imagem/anexo e incorporam links; verifique a sanitização e os headers de entrega

#### Clientes mobile

- SDKs mobile podem enviar MIME ou metadados não padrão; os servidores às vezes confiam em transformações feitas no cliente

#### Serverless e CDN

- Uploads direto no bucket com pós-processamento em Lambda/Workers; verifique se as decisões de segurança não foram delegadas aos frontends
- Cache de CDN do conteúdo enviado; garanta chaves de cache e headers corretos

### Metodologia de teste

1. **Mapeie o pipeline** - Cliente → ingress → storage → processadores → entrega. Anote onde ocorrem validação e auth
2. **Identifique os tipos permitidos** - Limites de tamanho, regras de nome de arquivo, chaves de storage e quem entrega o conteúdo
3. **Colete baselines** - Capture URLs e headers resultantes de uploads legítimos
4. **Exercite as famílias de bypass** - Jogos de extensão, MIME/content-type, magic bytes, polyglots, payloads em metadados, estrutura de arquivo compactado
5. **Valide a execução** - O conteúdo enviado consegue executar no servidor ou no cliente?

### Validação

1. Demonstre execução ou renderização de conteúdo ativo: web shell alcançável, ou SVG/HTML executando JS quando visualizado
2. Mostre bypass de filtro: upload aceito apesar das restrições, com evidência na recuperação
3. Prove fraquezas de header: renderização inline sem nosniff ou sem attachment
4. Mostre corrida ou brecha de pipeline: acesso antes de AV/CDR; extração fora do diretório pretendido
5. Forneça passos reproduzíveis: request/response do upload e do acesso subsequente

### Falsos positivos

- Upload armazenado mas nunca servido de volta; ou sempre servido como attachment com nosniff estrito
- Conversores rodam em sandboxes travados, sem IO externo e sem engines de script
- AV/CDR bloqueia o payload e coloca em quarentena; o acesso antes da varredura é impossível por design

### Impacto

- Execução remota de código na stack da aplicação ou no host da toolchain de mídia
- Cross-site scripting persistente e exfiltração de sessão/token via uploads servidos
- Distribuição de malware via storage/CDN público; dano de marca/reputação
- Perda ou corrupção de dados via sobrescrita/zip slip; degradação de serviço via zip bombs

### Dicas de especialista

1. Mantenha os PoCs mínimos: SVG/HTML minúsculo para XSS, PHP/ASP de uma linha onde fizer sentido
2. Sempre capture os headers da resposta de download e o MIME final; é isso que decide o comportamento do navegador
3. Prefira transformar formatos de risco em renderizações seguras (SVG→PNG) a uma sanitização complexa
4. Em fluxos presigned, restrinja todos os headers e chaves de objeto no servidor
5. Para arquivos compactados, extraia em chroot/jail com allowlist explícita; descarte symlinks e rejeite traversal
6. Teste as etapas finalize/complete em fluxos resumíveis; muitas validações só rodam no init
7. Verifique os processadores em background com EICAR e polyglots minúsculos
8. Quando não conseguir execução, mire em XSS armazenado ou execução de script guiada por header
9. Valide que as CDNs respeitam attachment/nosniff
10. Documente o comportamento completo do pipeline por tipo de asset

### Resumo

Upload seguro é uma propriedade do pipeline. Imponha controles estritos de tipo, tamanho e header; transforme ou remova conteúdo ativo; nunca execute nem renderize inline uploads não confiáveis; e mantenha o storage privado com acesso controlado e assinado.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
