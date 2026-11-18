---
name: hypothesis
description: Teste diferencial local baseado em propriedades com Hypothesis para parsers, canonicalizadores, serializadores, validadores, roteadores e outras funções puras, com ênfase em invariantes explícitos, shrinking, reprodutibilidade e uso limitado de recursos
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/hypothesis.md
---

# Teste diferencial com Hypothesis

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste diferencial local baseado em propriedades com Hypothesis para parsers,
canonicalizadores, serializadores, validadores, roteadores e outras funções puras,
com ênfase em invariantes explícitos, shrinking, reprodutibilidade e uso limitado
de recursos

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use [Hypothesis](https://hypothesis.readthedocs.io/) quando uma propriedade de
segurança puder ser expressa sobre código local e for provável que as falhas se
escondam em combinações de encoding, normalização, estrutura ou recuperação de
parser. É especialmente útil para comparar duas implementações ou verificar que
validação e consumo preservam o mesmo significado.

Não aponte geradores irrestritos para um serviço vivo. O Hypothesis é mais seguro
e mais útil contra adaptadores locais puros, sem rede, subprocesso, filesystem ou
efeitos colaterais de estado persistente.

### Instalação

Use um virtualenv isolado e instale uma versão fixada e revisada:

```bash
python -m pip install 'hypothesis==<reviewed-version>'
```

Projeto oficial: [Hypothesis](https://github.com/HypothesisWorks/hypothesis)

### Comece por um invariante

Escreva a relação de segurança antes de escrever as estratégias. Exemplos:

```text
allowlist(raw) implies sink(canonicalize(raw)) remains inside the allowed origin/path
validator(raw) accepts implies consumer(raw) assigns the same media type/structure
parse_A(raw) and parse_B(raw) agree on message boundaries and authoritative fields
serialize(parse(raw)) cannot introduce a delimiter, wildcard, traversal, or new field
```

Um teste que só verifica “não quebra” pode achar bugs de robustez, mas não
estabelece um diferencial de segurança.

### Harness diferencial mínimo

```python
from hypothesis import given, settings, strategies as st


def outcome(parser, raw):
    try:
        return ("accept", parser(raw))
    except ExpectedParseError as exc:
        return ("reject", type(exc).__name__)


@settings(max_examples=250, deadline=500)
@given(st.text(max_size=128))
def test_security_boundary(raw: str) -> None:
    checked = outcome(security_parser, raw)
    consumed = outcome(sink_parser, raw)
    assert equivalent_security_meaning(checked, consumed)
```

- Limite tamanhos de string/list/binário, recursão, exemplos e deadline.
- Construa entradas estruturadas a partir de tokens relevantes em vez de gerar ruído irrestrito.
- Normalize explicitamente os resultados esperados de accept/reject/error para que uma rejeição comum do parser não seja confundida com falha do property test.
- Use `st.one_of`, `st.sampled_from`, `st.lists`, `st.binary`, `st.text` e estratégias compostas para representar a gramática real.
- Adicione seeds de borda explícitas com `@example` para delimitadores e regressões conhecidas.
- Deixe o Hypothesis fazer o shrinking das falhas; o contraexemplo mínimo costuma ser a explicação mais clara da divergência entre parsers.

### Eixos de estratégia de alto valor

- encoding percentual e duplo, escapes malformados, separadores misturados
- normalização Unicode, caracteres de substituição, surrogates, case folding, IDNA
- segmentos de ponto, barra/barra invertida, paths absolutos/relativos, colisões de prefixo irmão
- campos duplicados, vazios, primeiro/último, unidos por vírgula ou com casing diferente
- comprimento declarado versus bytes reais, truncamento, padding e terminadores
- objetos aninhados, profundidade de parser, ordenação, chaves desconhecidas e recuperação de erro
- round trips de serialize/deserialize e comportamento de versão para versão

Gere apenas os eixos suportados pelo grafo de transformação do alvo. Spray
cartesiano de payloads obscurece a causalidade.

### Reprodutibilidade

- Mantenha o exemplo falho minimizado como um teste de regressão normal.
- Preserve revisão de código, lock de dependências, locale, plataforma e versões de parser/biblioteca.
- Mantenha o banco de exemplos do Hypothesis em um diretório de artefatos específico da tarefa quando o replay entre execuções importar.
- Em CI, conte com regressões explícitas armazenadas para os casos críticos; a descoberta aleatorizada as complementa.
- Classifique o nondeterminismo antes de suprimir health checks. Timing, estado global, ambiente e caches compartilhados podem criar diferenciais falsos e instáveis.

### Controles de segurança e de recursos

- Adapte as funções alvo para que os testes não alcancem a rede nem executem comandos.
- Use diretórios temporários e corpora não secretos para parsers que exigem arquivos.
- Coloque parsers nativos em um processo/container descartável e sem rede, com tetos de CPU, memória, tamanho de arquivo e processos.
- Não desative deadlines globalmente para esconder travamentos; isole e limite exemplos intencionalmente lentos.
- Um crash, timeout ou alocação excessiva é um resultado de robustez. Prove uma fronteira de segurança ou a explorabilidade separadamente.
- Nunca reutilize credenciais capturadas, conteúdo de cliente ou requisições de produção como corpora generativos sem sanitização.

### Entregável de validação

1. invariante declarado e por que ele protege uma fronteira de segurança
2. adaptadores e par exato de componente/versão comparado
3. estratégias limitadas e configurações de recursos
4. contraexemplo minimizado e as duas interpretações
5. teste de regressão explícito e estável
6. traço de impacto da divergência até o consumidor privilegiado
7. resultado da versão corrigida ou do invariante corrigido

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
