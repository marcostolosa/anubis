---
name: arjun
description: "Descoberta de parâmetros HTTP ocultos com o arjun (GET/POST/JSON/XML), para expor superfície de ataque não documentada antes de fuzzar valores."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do arjun

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Bateu num alvo fora de escopo, para na hora.

## Quando usar

Antes de fuzzar valores, preciso saber que parâmetros o endpoint aceita e ninguém
documentou. O arjun descobre isso: ele chuta nomes de parâmetro de uma wordlist e
observa a diferença na resposta (tamanho, status, conteúdo) para deduzir quais o
servidor processa. Parâmetro escondido costuma ser a porta de entrada de IDOR,
SSRF, injeção e bypass de controle que a interface não expõe.

Casos típicos:
- Mapear parâmetros aceitos por um endpoint de API antes de testar injeção.
- Achar parâmetros de debug/admin que ficaram no código mas não aparecem na UI.
- Rodar sobre uma lista de endpoints para ampliar a superfície de uma vez.

## Pré-requisitos / escopo

- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando.
- Sandbox de pé; proxy de evidência ativo quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``): o
  arjun pode disparar muita requisição, então taxa e threads entram no budget.

## Procedimento

Docs oficiais:
- https://github.com/s0md3v/Arjun

Sintaxe canônica:
`arjun -u <url> [flags]`

### Flags de alto sinal

- `-u <url> endpoint alvo`
- `-m <GET|POST|JSON|XML> método`
- `-oJ <file> saída JSON`
- `-i <file> importa lista de URLs`
- `-w <wordlist> wordlist de parâmetros`
- `-t <n> threads`
- `-d <seg> delay`
- `--stable modo estável (menos falso positivo)`
- `-H <header> header extra`

### Flags que afinam a descoberta (uso real)

- `-c <n>` tamanho do chunk: quantos parâmetros vão por requisição. Chunk menor é mais lento e mais preciso; maior é mais rápido e mais sujeito a ruído.
- `-oT <file>` saída em texto, quando não quero JSON.
- `-T <seg>` timeout por requisição.
- `--rate-limit <n>` teto de requisições por segundo; o freio de ruído mais direto.
- `--passive` descoberta passiva a partir de fontes externas (ex.: histórico/arquivo), sem bater no alvo com força bruta de nomes.
- `--include <dado>` injeta dado fixo (parâmetros ou headers) em toda requisição, útil para manter contexto/sessão.
- `-q` modo silencioso, só o essencial na saída.

Baseline seguro para agente em automação:
`arjun -u https://target/api/resource -m GET -oJ arjun.json`

Padrões comuns:
- Parâmetros GET: `arjun -u https://target/page -m GET -oJ arjun.json`
- API JSON: `arjun -u https://target/api -m JSON -oJ arjun.json`
- Vários endpoints: `arjun -i urls.txt -m GET -oJ arjun.json`
- Com freio de ruído e timeout: `arjun -u https://target/api -m GET --rate-limit 20 -T 10 -oJ arjun.json`
- Mantendo sessão autenticada: `arjun -u https://target/api -m JSON -H 'Cookie: session=...' -oJ arjun.json`

### Regras de uso

- Use `--stable` em alvo instável para cortar falso-positivo: ele repete e
  confirma antes de declarar o parâmetro.
- Respeite `-d`/`-t`/`--rate-limit` para não estourar o budget de ruído nem
  derrubar o alvo. Endpoint sensível pede chunk menor e taxa baixa.
- Se a resposta do alvo varia muito por conta própria (conteúdo dinâmico), o
  arjun erra mais: aperte o `--stable` e reduza o chunk.
- Passe os parâmetros achados adiante: dalfox (XSS), ffuf (fuzzing de valores) e
  teste manual (IDOR/SSRF/injeção).

### Encadeamento com o resto do fluxo

- A entrada são endpoints vivos saídos do crawling, do nuclei e do wapiti.
- A saída (parâmetros ocultos por endpoint) vira superfície de ataque registrada,
  consumida pelos scanners de injeção e pelo teste manual.

Em caso de dúvida, consulte web_search com o nome da ferramenta e a flag em questão.

## Evidência a capturar

- Saída bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versão da ferramenta.
- Quando roteado pelo proxy, a request/response que evidencia o parâmetro aceito.
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada

Lista de parâmetros ocultos por endpoint, registrada como superfície de ataque
para fuzzing e testes de injeção.
