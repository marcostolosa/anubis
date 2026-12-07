---
name: hypothesis
description: Teste diferencial local, baseado em propriedades, com Hypothesis para parser, canonicalizador, serializador, validador, roteador e outras funcoes puras. Enfase em invariante de seguranca explicito, shrinking, reprodutibilidade e uso contido de recursos.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Teste diferencial com Hypothesis

> Uso autorizado apenas. O que está aqui só vale dentro do escopo/RoE carregados
> em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando dá para expressar uma propriedade de segurança sobre código local e a falha
provavelmente se esconde em combinação de encoding, normalização, estrutura ou
recuperação de parser. É o caso típico de dois componentes que deveriam concordar
sobre a mesma entrada e não concordam: um valida e outro consome, um parser checa
e outro usa. O ganho vem de comparar duas implementações (diferencial) ou verificar
que validação e consumo preservam o mesmo significado. Serve bem para parser,
canonicalizador de URL/path, serializador, validador e roteador: funções puras,
onde a entrada manda no resultado e não há efeito colateral escondendo a causa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  tem que estar in-scope antes de qualquer comando.
- Sandbox de pé; proxy de evidência rodando quando houver tráfego HTTP (aqui,
  normalmente, não há: o teste é local e sem rede, e assim deve ficar).
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). O
  Hypothesis consome CPU local, não rede: o budget aqui é tempo de máquina, não
  barulho no alvo.

## Procedimento
Use [Hypothesis](https://hypothesis.readthedocs.io/) quando a propriedade de
segurança couber sobre código local e as falhas provavelmente estiverem em
combinação de encoding, normalização, estrutura ou recuperação de parser. É
especialmente útil para comparar duas implementações ou verificar que validação e
consumo guardam o mesmo significado da entrada.

Não aponte gerador irrestrito para serviço vivo. O Hypothesis é mais seguro e mais
útil contra adaptador local puro, sem rede, subprocesso, filesystem ou efeito
colateral de estado persistente. A ideia é isolar a lógica alvo num adaptador que
só recebe entrada e devolve resultado, e martelar esse adaptador, nunca o sistema
inteiro em produção.

### Instalação

Use um virtualenv isolado e instale uma versão fixada e revisada:

```bash
python -m pip install 'hypothesis==<reviewed-version>'
```

Fixe a versão (e registre-a): property test sem versão travada é irreprodutível,
porque o comportamento de geração e de shrinking muda entre releases. Projeto
oficial: [Hypothesis](https://github.com/HypothesisWorks/hypothesis).

### Comece por um invariante

Escreva a relação de segurança antes de escrever as estratégias. Exemplos:

```text
allowlist(raw) implies sink(canonicalize(raw)) remains inside the allowed origin/path
validator(raw) accepts implies consumer(raw) assigns the same media type/structure
parse_A(raw) and parse_B(raw) agree on message boundaries and authoritative fields
serialize(parse(raw)) cannot introduce a delimiter, wildcard, traversal, or new field
```

Um teste que só verifica "não quebra" pode achar bug de robustez, mas não
estabelece um diferencial de segurança. A pergunta não é "o parser aguenta?", e
sim "dois componentes concordam sobre o significado da entrada?". É a discordância
entre eles que vira bypass de validação, path traversal ou request smuggling.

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

- Limite tamanho de string/lista/binário, profundidade de recursão, número de
  exemplos e deadline. Sem teto, o gerador diverge e o teste fica lento e instável.
- Monte entrada estruturada a partir dos tokens relevantes em vez de gerar ruído
  irrestrito: payload que respeita a gramática real do alvo acha bug que texto
  aleatório nunca encosta.
- Normalize de forma explícita os resultados accept/reject/error, para rejeição
  comum do parser não ser confundida com falha do property test. Sem isso, o teste
  "falha" por motivo errado e você caça um fantasma.
- Use `st.one_of`, `st.sampled_from`, `st.lists`, `st.binary`, `st.text` e
  estratégia composta (`st.builds`, `@st.composite`) para representar a gramática
  real. `st.sampled_from` fixa o vocabulário de tokens que importa; `@st.composite`
  monta estrutura aninhada com invariante entre campos.
- Adicione seed de borda explícita com `@example` para delimitador e regressão
  conhecida: isso garante que o caso crítico sempre roda, mesmo quando a geração
  aleatória não o sorteia.
- Deixe o Hypothesis fazer o shrinking das falhas; o contraexemplo mínimo costuma
  ser a explicação mais clara da divergência entre os parsers. Não minimize à mão:
  a redução automática revela o menor gatilho, que é o que entra no finding.

### Eixos de estratégia de alto valor

- encoding percentual e duplo, escape malformado, separador misturado
- normalização Unicode, caractere de substituição, surrogate, case folding, IDNA
- segmento de ponto, barra/barra invertida, path absoluto/relativo, colisão de
  prefixo irmão
- campo duplicado, vazio, primeiro/último, unido por vírgula ou com casing diferente
- comprimento declarado versus bytes reais, truncamento, padding e terminador
- objeto aninhado, profundidade de parser, ordenação, chave desconhecida e
  recuperação de erro
- round trip de serialize/deserialize e comportamento de versão para versão

Gere só os eixos que o grafo de transformação do alvo de fato suporta. Spray
cartesiano de payload obscurece a causalidade: você acha "uma" falha mas não sabe
qual eixo a causou. Escolha o eixo que casa com a transformação suspeita (se o
alvo canonicaliza path, martele segmento de ponto e barra; se desdobra encoding,
martele percentual duplo) e isole a causa.

### Reprodutibilidade

- Guarde o exemplo falho minimizado como teste de regressão normal.
- Preserve a revisão de código, o lock de dependências, o locale, a plataforma e as
  versões de parser/biblioteca: qualquer um desses muda o resultado e torna a falha
  irreproduzível depois.
- Mantenha o banco de exemplos do Hypothesis num diretório de artefato específico da
  tarefa quando o replay entre execuções importar; assim a falha achada numa
  execução volta a disparar na seguinte.
- Em CI, conte com regressão explícita armazenada para o caso crítico; a descoberta
  aleatorizada complementa, não substitui, o conjunto fixo.
- Classifique o nondeterminismo antes de suprimir health check. Timing, estado
  global, ambiente e cache compartilhado criam diferencial falso e instável que
  parece bug mas é ruído do harness. Suprimir o health check sem entender a causa
  esconde tanto o ruído quanto o bug real.

### Controles de segurança e de recursos

- Adapte a função alvo para que o teste não alcance a rede nem execute comando. O
  property test martela milhares de entradas: se cada uma disparar requisição ou
  processo, você transforma um teste local em um ataque de verdade e em DoS da
  própria máquina.
- Use diretório temporário e corpora não secreto para parser que exige arquivo.
- Coloque parser nativo num processo/container descartável e sem rede, com teto de
  CPU, memória, tamanho de arquivo e número de processos. Parser nativo
  frequentemente trava ou estoura memória em entrada maliciosa, e você quer que o
  estouro aconteça isolado, não derrubando o sandbox.
- Não desative deadline globalmente para esconder travamento; isole e limite o
  exemplo intencionalmente lento. Deadline desligado transforma hang em teste que
  nunca termina.
- Crash, timeout ou alocação excessiva é resultado de robustez. Prove a fronteira
  de segurança ou a explorabilidade separadamente: um crash em fuzzing não é, por
  si só, um bypass de segurança, e misturar os dois enfraquece o relatório.
- Nunca reutilize credencial capturada, conteúdo de cliente ou requisição de
  produção como corpus generativo sem sanitização: dado real vira entrada de teste
  e pode vazar no artefato.

### Entregável de validação

1. invariante declarado e por que ele protege uma fronteira de segurança
2. adaptadores e o par exato de componente/versão comparado
3. estratégias limitadas e configuração de recursos
4. contraexemplo minimizado e as duas interpretações divergentes
5. teste de regressão explícito e estável
6. traço do impacto da divergência até o consumidor privilegiado
7. resultado da versão corrigida ou do invariante corrigido

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta (Hypothesis e a lib alvo), locale e plataforma,
- O contraexemplo minimizado e o arquivo de teste que o reproduz, salvos como
  regressão,
- Assets descobertos (componente vulnerável, par de versões, consumidor
  privilegiado atingido) registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses
priorizadas por exposição, aqui na forma de um diferencial de segurança provado:
dois componentes que discordam sobre a mesma entrada, com o contraexemplo mínimo e
o traço até o impacto.
