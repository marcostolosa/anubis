---
name: semantic-confusion
description: Confusao semantica entre componentes - diferencial de parser, deriva de normalizacao, identidade de email e IDNA, campo sobrecarregado, deriva de ciclo de vida, redirect interno, traducao de protocolo e divergencia validador/sink
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Semantic Confusion

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando dois ou mais componentes consomem o mesmo valor influenciado pelo atacante. A questao nao e se a entrada e validada, e se todo consumidor atribui o mesmo significado ao valor no momento em que toma uma decisao de seguranca. A cadeia costuma atravessar validador, roteador, proxy, framework, parser, filesystem, interpretador, cache ou browser - e um valor seguro numa representacao pode virar perigoso apos decode, normalizacao, fallback ou mutacao de campo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A condicao de maior sinal e `security_check(value_A)` seguida de `sink(transform(value_A))` quando a representacao checada e a consumida nao sao equivalentes. Por isso o metodo e desenhar o grafo de transformacao primeiro, isolar uma divergencia por vez e provar as duas interpretacoes.

### Autorizacao e seguranca do teste

Rode diferenciais ativos so contra alvo autorizado. Preserve allowlist de destino e defina teto de request, taxa, body, resposta, timeout e retry. Casos de framing malformado, body atrasado, entrada superdimensionada ou exaustao de recurso ficam para lab isolado e reiniciavel, com monitoramento de saude. Use canary sintetico, acao reversivel ou identificador de callback constante por teste, e nunca coloque segredo derivado do alvo em label/body de OAST. Mude um eixo de representacao por vez. Combine com `browser_security` quando o consumidor final for contexto de browser/worker/cache; para deriva pura de ownership (todo componente resolve o nome igual), use `infrastructure_lifecycle` em vez desta skill.

### O grafo de transformacao

```text
bytes crus
  -> parser de transporte
  -> representacao em proxy / middleware
  -> decisao de autorizacao ou validacao
  -> rewrite / decode / normalizacao
  -> redirect interno ou dispatch
  -> interpretacao do sink final
```

Em cada aresta registre: a representacao exata (bytes, string, URL, path, lista de headers, campo estruturado); o componente dono e sua versao; a transformacao e o comportamento de erro/fallback; a decisao de seguranca antes ou depois; se original e transformado continuam disponiveis ao mesmo tempo; e se um campo troca de tipo semantico (filename para URL, MIME para handler).

### Classes de alto valor

**Diferencial de parser.** Compare o parse de browser, framework, proxy, biblioteca e backend sobre exatamente os mesmos bytes. Teste campo duplicado e unido por virgula, first-match vs last-match, recuperacao de token invalido, comentario, quoting e membro vazio. Cubra URL, MIME, JSON, multipart, XML, cookie, headers forwarded e objeto serializado. Leniencia so e segura quando todo consumidor downstream for leniente da mesma forma.

**Normalizacao e canonicalizacao.** Mapeie contagem de percent-decoding, conversao Unicode, barra vs barra invertida, remocao de dot-segment, case folding, IDNA e limpeza de filesystem. Compare checagem de prefixo de string com comparacao segment-aware ou origin-aware. Teste Unicode malformado: um code point rejeitado pode virar delimitador ou wildcard depois. Trate path, query e fragment em separado.

**Identidade de email e conta.** Um endereco e ao mesmo tempo seletor de principal e destino de entrega:
```text
endereco submetido ou do IdP
  -> normalizacao / IDNA da aplicacao
  -> comparacao e collation no banco
  -> principal local selecionado
  -> binding de token, sessao, convite ou link
  -> destinatario ou identidade vinculada consumido pelo servico final
```
Cubra recovery, magic link, convite, unicidade de registro, troca de email e account linking OAuth/OIDC. Determine se dois enderecos nao identicos selecionam o mesmo principal protegido enquanto SMTP ou um IdP os roteia para donos diferentes. Em recovery, o controle negativo primario e lookup exato mais entrega ao valor armazenado; lookup fuzzy mais entrega ao valor submetido e alto risco. Em black-box, reporte a equivalencia observada sem nomear collation ou algoritmo de provedor sem evidencia. Use so caixa ou dominio de teste autorizado. Resposta generica de sucesso nao e prova: mostre que a variante seleciona o principal protegido, que a autoridade chega a caixa controlada e que o resgate entrega o acesso; se nao der para observar entrega/resgate, mantenha como `needs_follow_up`.

**Campo sobrecarregado.** Ache campo reutilizado para conceitos diferentes (path vs URL, content-type vs handler, display name vs nome executavel). Trace todo escritor e leitor pelo ciclo de vida, procure fallback implicito (quando o campo pretendido esta vazio, outro vira autoritativo) e exercite o campo apos erro, rewrite, subrequest, retry, redirect interno e upgrade/downgrade de protocolo.

**Ciclo de vida e estado.** Dispare caminhos de erro que deveriam encerrar o processamento e verifique se as fases seguintes param de fato. Procure metadata obsoleta copiada para nova request, subrequest, job de background, cache ou retry. Compare acesso externo direto com dispatch interno: a borda pode inspecionar a URL publica enquanto o resolver interno abre outro path. Teste dependencia de ordem (validacao antes do rewrite, auth antes da normalizacao de rota).

**Traducao de fronteira.** Mapeie HTTP/2 para HTTP/1, reescrita proxy para app, URL para filesystem, detector de upload para consumidor, roteador do cliente para construcao de request de API. Em lab reiniciavel e so com evidencia, varie framing, atraso/tamanho de body limitados, content-type, pseudo-header e conversao de metodo. Nao assuma que um WAF ou sidecar ve o body completo ou a request final normalizada.

**Namespace e fallback de resolucao.** Identifique nomes resolvidos em varios escopos (path local, `PATH`, cache, registry privado e publico, diretorio de plugin, search path de template, autoloader). Registre a ordem de lookup e o que acontece quando o alvo pretendido falta. Compare nome de pacote protegido com nome de comando/binario/alias exposto (no npm, um pacote com escopo pode expor um `bin` sem escopo). Trate fallback remoto automatico como fronteira de execucao e carregue `npx_confusion` quando `npx`/`npm exec` puder reinterpretar executavel ausente como spec de pacote publico.

### Reconhecimento

**Black-box.** Capture baseline limpo com bytes crus; mude um eixo por vez (profundidade de encoding, delimitador, duplicata, separador, metodo, protocolo, framing de body, forma Unicode); compare status, headers, digest/tamanho de body, timing, redirect, estado de cache e callback out-of-band; replique por caminhos diferentes (origem direta vs CDN, HTTP/1.1 vs HTTP/2, rota publica vs host alternativo, sincrono vs background); e agrupe respostas por comportamento antes de escalar.

**Com acesso ao codigo.** Encontre toda leitura e escrita de campo compartilhado de request/contexto, nao so o sink obvio. Trace route matching, middleware de auth, rewrite, redirect interno, selecao de handler e geracao de resposta na ordem real. Inventarie chamadas de decode/parse/normalize e anote se retorno ou erro sao ignorados. Procure fallback de compatibilidade, alias legado, recuperacao permissiva e handler default. Inspecione defaults de empacotamento e deploy.

### Matriz diferencial

| Eixo | Variantes |
|---|---|
| Encoding | cru, uma vez, duas vezes, caixa mista, Unicode malformado |
| Estrutura | duplicado, unido por virgula, membro vazio, com aspas, sufixo tipo comentario |
| Path | `/`, `\\`, `//`, dot segment, absoluto, colisao de prefixo irmao |
| URL | userinfo, IP numerico, radix alternativo, ponto final, split query/fragment |
| Transporte | HTTP/1.1, HTTP/2, body chunked/fixo, DATA atrasado, body superdimensionado |
| Ciclo de vida | normal, erro, retry, redirect interno, cache hit, worker de background |
| Consumidor | borda, aplicacao, biblioteca, filesystem, interpretador, browser |

Selecione so os eixos sustentados por evidencia e registre qual componente viu qual representacao. Para dois parsers ou funcoes validador/consumidor locais, carregue `hypothesis` e expresse a relacao esperada como propriedade; para um fluxo HTTP ordenado, carregue `hurl` e codifique os ambientes vulneravel, corrigido e controle negativo. Use harness de bytes crus quando um client de alto nivel normalizaria a ambiguidade.

### Encadeamento

Trate o primeiro diferencial como primitiva e pergunte que autoridade o consumidor posterior tem: bypass de auth/ACL leva a rota ou arquivo protegido; confusao de path/URL leva a divulgacao de fonte, SSRF, socket local ou handler inesperado; mismatch detector/consumidor leva a processamento ativo de upload ou execucao inline no browser; carryover de estado em redirect interno leva a selecao de handler ou bypass de politica; fallback de search-path leva a resolucao de codigo controlado; decode no browser/roteador leva a path traversal client-side, acao tipo CSRF ou sink de XSS. Enumere gadget local so apos provar a primitiva, preferindo classes genericas (interpretador, template engine, ferramenta de debug, script de pacote, socket local, autoload) a lista por fornecedor.

### Validacao

Um achado valido inclui: os bytes ou a entrada estruturada exatos; a representacao vista pelo controle de seguranca; a representacao diferente vista pelo consumidor final; a transformacao ou evento de ciclo de vida que criou a diferenca; resultados pareados de controle e exploit repetidos; versao, protocolo, config e pre-requisito de interacao; e uma prova minima de impacto que nao dependa de comportamento indefinido nao relacionado.

### Falsos positivos

- Mensagem de erro diferente com autorizacao e sink finais identicos.
- Parser aceita sintaxe estranha mas o consumidor preserva o mesmo significado seguro.
- Diferenca de normalizacao visivel so em log, sem decisao de seguranca entre as representacoes.
- Lookalike Unicode/Punycode que nao seleciona outro principal nem recebe autoridade.
- Comparacao permissiva no banco onde o recovery ainda usa o endereco canonico armazenado.
- Bypass de WAF onde a app rejeita a request de forma identica.
- Comportamento especifico de versao alegado como universal sem testar o deploy.
- Candidato de search-path com nome do atacante que nao pode ser criado, carregado ou executado.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
