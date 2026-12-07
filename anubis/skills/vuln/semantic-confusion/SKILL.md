---
name: semantic-confusion
description: Confusao semantica entre componentes - parser differential, deriva de normalizacao, identidade de email e IDNA, campo sobrecarregado, deriva de ciclo de vida, redirect interno, traducao de protocolo e divergencia validador/sink
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Semantic Confusion

> Uso autorizado apenas. Nada aqui vale fora do escopo e das regras de engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo, voce para na hora.

## Quando usar
Use quando dois ou mais componentes consomem o mesmo valor influenciado pelo atacante. A
pergunta nao e se a entrada e validada: e se todo consumidor atribui o mesmo significado ao
valor no exato momento em que toma uma decisao de seguranca. A cadeia quase sempre atravessa
validador, roteador, proxy, framework, parser, filesystem, interpretador, cache ou browser, e
um valor que era seguro numa representacao vira perigoso depois de um decode, uma normalizacao,
um fallback ou uma mutacao de campo. O bug nao esta num componente: esta no desacordo entre
eles.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo valido (``anubis.guard.scope``). O alvo precisa estar
  in-scope antes de qualquer comando.
- Sandbox ativo, e proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A condicao de maior sinal e `security_check(value_A)` seguida de `sink(transform(value_A))`
quando a representacao checada nao e equivalente a representacao consumida. Por isso o metodo e:
desenhar o grafo de transformacao primeiro, isolar uma divergencia de cada vez e provar as duas
interpretacoes lado a lado, uma que passa pelo check e outra que o sink executa.

### Autorizacao e seguranca do teste

Rode diferencial ativo so contra alvo autorizado. Preserve a allowlist de destino e defina teto
de request, taxa, body, resposta, timeout e retry. Caso de framing malformado, body atrasado,
entrada superdimensionada ou exaustao de recurso fica pra lab isolado e reiniciavel, com
monitoramento de saude. Use canary sintetico, acao reversivel ou identificador de callback
constante por teste, e nunca coloque segredo derivado do alvo em label ou body de OAST (DNS e
log de terceiro vazam). Mude um eixo de representacao por vez. Combine com `browser_security`
quando o consumidor final for contexto de browser, worker ou cache. Pra deriva pura de
ownership (quando todo componente resolve o nome igual e o problema e de quem possui o nome),
use `infrastructure_lifecycle` em vez desta skill.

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

Em cada aresta, anote: a representacao exata (bytes, string, URL, path, lista de headers, campo
estruturado); o componente dono e sua versao; a transformacao e o comportamento de erro ou de
fallback; se a decisao de seguranca acontece antes ou depois dela; se o original e o
transformado continuam disponiveis ao mesmo tempo; e se algum campo troca de tipo semantico
(filename vira URL, MIME vira seletor de handler).

### Classes de alto valor

**Parser differential.** Compare o parse de browser, framework, proxy, biblioteca e backend
sobre exatamente os mesmos bytes. Teste campo duplicado e campo unido por virgula, first-match
versus last-match, recuperacao de token invalido, comentario, quoting e membro vazio. Cubra URL,
MIME, JSON, multipart, XML, cookie, header forwarded e objeto serializado. O caso de assinatura
desta classe e request smuggling: desacordo entre proxy e backend sobre `Content-Length` versus
`Transfer-Encoding` (CL.TE, TE.CL, TE.TE com obfuscacao do header). Lenience so e segura quando
todo consumidor downstream for leniente da mesma forma; basta um ser rigido pra abrir a fenda.

**Normalizacao e canonicalizacao.** Mapeie contagem de percent-decoding (decode simples versus
duplo versus triplo), conversao Unicode, barra versus barra invertida, remocao de dot-segment,
case folding, IDNA e limpeza de filesystem. Compare checagem de prefixo de string contra
comparacao ciente de segmento ou de origem (`startsWith("/admin")` burlado por `/admin/../x` ou
por `/Admin`). Teste Unicode malformado: um code point rejeitado numa etapa pode virar
delimitador ou wildcard na etapa seguinte (overlong UTF-8, `%c0%af` pra `/`, normalizacao NFKC
que colapsa caracteres). Trate path, query e fragment em separado, porque cada um tem regra
propria.

**Identidade de email e conta.** Um endereco e, ao mesmo tempo, seletor de principal e destino
de entrega, e esses dois papeis nem sempre normalizam igual:

```text
endereco submetido ou vindo do IdP
  -> normalizacao / IDNA da aplicacao
  -> comparacao e collation no banco
  -> principal local selecionado
  -> binding de token, sessao, convite ou link
  -> destinatario ou identidade vinculada consumido pelo servico final
```

Cubra recovery, magic link, convite, unicidade de registro, troca de email e account linking de
OAuth/OIDC. Determine se dois enderecos nao identicos selecionam o mesmo principal protegido
enquanto o SMTP ou o IdP os roteia pra donos diferentes (`victim@target.com` versus
`victim@target.com ` com espaco, versus `vıctim` com i turco, versus
`victim@target.com@attacker.com`, versus subaddressing `victim+x@`). No recovery, o controle
negativo primario e lookup exato mais entrega ao valor armazenado; lookup fuzzy mais entrega ao
valor submetido e alto risco. Em black-box, reporte a equivalencia observada sem afirmar a
collation ou o algoritmo do provedor sem evidencia. Use so caixa ou dominio de teste autorizado.
Resposta generica de sucesso nao e prova: mostre que a variante seleciona o principal protegido,
que a autoridade chega na caixa controlada e que o resgate entrega o acesso. Se nao der pra
observar entrega nem resgate, mantenha como `needs_follow_up`.

**Campo sobrecarregado.** Ache campo reusado pra conceitos diferentes (path versus URL,
content-type versus handler, display name versus nome executavel). Trace todo escritor e todo
leitor pelo ciclo de vida, procure fallback implicito (quando o campo pretendido esta vazio,
outro vira autoritativo) e exercite o campo depois de erro, rewrite, subrequest, retry, redirect
interno e upgrade ou downgrade de protocolo.

**Ciclo de vida e estado.** Dispare o caminho de erro que deveria encerrar o processamento e
confirme se as fases seguintes param de fato (muitas vezes o codigo loga o erro mas segue
executando). Procure metadado obsoleto copiado pra nova request, subrequest, job de background,
cache ou retry. Compare acesso externo direto com dispatch interno: a borda pode inspecionar a
URL publica enquanto o resolver interno abre outro path. Teste dependencia de ordem (validacao
antes do rewrite, auth antes da normalizacao de rota).

**Traducao de fronteira.** Mapeie HTTP/2 para HTTP/1, reescrita de proxy para app, URL para
filesystem, detector de upload para consumidor, roteador do cliente para construcao de request
de API. Em lab reiniciavel e so com evidencia, varie framing, atraso e tamanho de body
limitados, content-type, pseudo-header e conversao de metodo. Nao assuma que o WAF ou o sidecar
ve o body completo nem a request final ja normalizada: downgrade de HTTP/2 pra HTTP/1 e um
classico de request smuggling porque o backend reconstroi a request com outra regra.

**Namespace e fallback de resolucao.** Identifique nome resolvido em varios escopos (path local,
`PATH`, cache, registry privado e publico, diretorio de plugin, search path de template,
autoloader). Registre a ordem de lookup e o que acontece quando o alvo pretendido falta. Compare
nome de pacote protegido com nome de comando, binario ou alias exposto (no npm, um pacote com
escopo pode expor um `bin` sem escopo; dependency confusion quando o registry publico vence o
privado). Trate fallback remoto automatico como fronteira de execucao e carregue `npx_confusion`
quando `npx` ou `npm exec` puder reinterpretar executavel ausente como spec de pacote publico.

### Reconhecimento

**Black-box.** Capture baseline limpo com os bytes crus; mude um eixo por vez (profundidade de
encoding, delimitador, duplicata, separador, metodo, protocolo, framing de body, forma Unicode);
compare status, headers, digest e tamanho de body, timing, redirect, estado de cache e callback
out-of-band; replique pelos caminhos diferentes (origem direta versus CDN, HTTP/1.1 versus
HTTP/2, rota publica versus host alternativo, sincrono versus background); e agrupe as respostas
por comportamento antes de escalar.

**Com acesso ao codigo.** Encontre toda leitura e toda escrita de campo compartilhado de request
ou de contexto, nao so o sink obvio. Trace route matching, middleware de auth, rewrite, redirect
interno, selecao de handler e geracao de resposta na ordem real de execucao. Inventarie chamada
de decode, parse e normalize e anote se o retorno ou o erro sao ignorados. Procure fallback de
compatibilidade, alias legado, recuperacao permissiva e handler default. Inspecione default de
empacotamento e de deploy.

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

Selecione so os eixos sustentados por evidencia e registre qual componente viu qual
representacao. Pra dois parsers, ou pra um par validador/consumidor local, carregue `hypothesis`
e expresse a relacao esperada como propriedade. Pra um fluxo HTTP ordenado, carregue `hurl` e
codifique os tres ambientes: vulneravel, corrigido e controle negativo. Use harness de bytes
crus quando um client de alto nivel normalizaria a ambiguidade antes de ela chegar no alvo
(curl, requests e afins "consertam" a request e escondem o bug).

### Encadeamento

Trate o primeiro diferencial como primitiva e pergunte que autoridade o consumidor posterior
tem: bypass de auth ou de ACL leva a rota ou arquivo protegido; confusao de path ou de URL leva
a divulgacao de fonte, SSRF, socket local ou handler inesperado; mismatch detector/consumidor
leva a processamento ativo de upload ou execucao inline no browser; carryover de estado em
redirect interno leva a selecao de handler ou bypass de politica; fallback de search-path leva a
resolucao de codigo controlado; decode no browser ou no roteador leva a path traversal
client-side, acao tipo CSRF ou sink de XSS. Enumere gadget local so depois de provar a
primitiva, preferindo classe generica (interpretador, template engine, ferramenta de debug,
script de pacote, socket local, autoload) a lista por fornecedor.

### Validacao

Um achado valido inclui: os bytes ou a entrada estruturada exatos; a representacao vista pelo
controle de seguranca; a representacao diferente vista pelo consumidor final; a transformacao ou
o evento de ciclo de vida que criou a diferenca; resultado pareado de controle e de exploit,
repetidos; versao, protocolo, config e pre-requisito de interacao; e uma prova minima de impacto
que nao dependa de comportamento indefinido nao relacionado.

### Falsos positivos

- Mensagem de erro diferente, mas com autorizacao e sink finais identicos.
- Parser aceita sintaxe estranha, mas o consumidor preserva o mesmo significado seguro.
- Diferenca de normalizacao que aparece so no log, sem decisao de seguranca entre as representacoes.
- Lookalike Unicode ou Punycode que nao seleciona outro principal nem recebe autoridade.
- Comparacao permissiva no banco onde o recovery ainda usa o endereco canonico armazenado.
- Bypass de WAF onde a app rejeita a request de forma identica (o WAF e secundario, a app barrou).
- Comportamento especifico de uma versao alegado como universal sem testar o deploy real.
- Candidato de search-path com nome do atacante que nao pode ser criado, carregado nem executado.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy), com as duas
  representacoes lado a lado.
- PoC minimo executavel e os passos exatos de reproducao.
- Resultado observado que prova o impacto (dado vazado, execucao, bypass de auth ou de politica).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao
OWASP e evidencia vinculada. Diferenca de parsing sem decisao de seguranca entre as duas
representacoes e curiosidade, nao finding.
