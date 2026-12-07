---
name: wapiti
description: "Varredura black-box de vulnerabilidades web com o wapiti: SQLi, XSS, LFI, injeção de comando, SSRF e outras classes, com escopo de crawl controlado e saída JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do wapiti

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Bateu num alvo fora de escopo, para na hora.

## Quando usar

Para uma varredura automatizada e ampla de vulnerabilidades web num alvo
in-scope: o wapiti faz o crawl do app e injeta nos pontos que encontra, cobrindo
várias classes de uma vez. Uso como complemento, não como substituto: ele abre
frente que o teste manual e o nuclei fecham depois. Bom quando quero cobertura de
superfície num app que ainda não mapeei por completo.

Casos típicos:
- Passar um app desconhecido por uma bateria de módulos (SQLi, XSS, LFI, exec,
  SSRF) e sair com uma lista de candidatos.
- Focar módulos específicos quando já sei a classe de bug que vale investigar.
- Cobrir área autenticada dentro do escopo, passando sessão.

## Pré-requisitos / escopo

- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando.
- Sandbox de pé; proxy de evidência ativo quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``): é
  ele que dita o quão fundo deixo o crawl e o `--scope`.

## Procedimento

Docs oficiais:
- https://wapiti-scanner.github.io/
- https://github.com/wapiti-scanner/wapiti

Sintaxe canônica:
`wapiti -u <url> [flags]`

### Flags de alto sinal

- `-u <url> alvo`
- `-m <modulos> módulos (sql,xss,exec,file,ssrf,...)`
- `--scope <page|folder|domain|url> escopo do crawl`
- `-d <n> profundidade`
- `-f <json|html> formato`
- `-o <path> saída`
- `--flush-session reinicia a sessão`
- `-x <url> exclui URL`
- `-H <header> header`
- `-c <cookie> cookies`

### Flags que controlam alcance e ruído (uso real)

- `-S, --scan-force <modo>` agressividade do scan (de paranoid a insane): controla quantas variações de payload por parâmetro, o principal regulador de ruído.
- `--max-scan-time <seg>` teto de tempo total; evita um crawl que não termina em app grande.
- `--max-depth <n>` limita a profundidade do crawl (complementa o `-d`).
- `-p, --proxy <url>` roteia pelo proxy de evidência para capturar o tráfego.
- `-t, --timeout <seg>` timeout por requisição.
- `-A, --user-agent <ua>` define o User-Agent.
- `--verify-ssl <0|1>` liga/desliga a validação do certificado (0 para alvo com TLS quebrado dentro do escopo).
- `-a, --auth-cred <login%senha>` com `--auth-method <basic|digest|ntlm|...>` para autenticação HTTP.
- `--list-modules` lista os módulos disponíveis para montar o `-m` com precisão.
- `--level <n>` ajusta a profundidade da análise de alguns módulos.

Baseline seguro para agente em automação:
`wapiti -u https://target --scope folder -f json -o wapiti.json`

Padrões comuns:
- Scan padrão de uma pasta: `wapiti -u https://target --scope folder -f json -o wapiti.json`
- Módulos focados: `wapiti -u https://target -m sql,xss,ssrf --scope domain -f json -o wapiti.json`
- Scan com teto de tempo e pelo proxy: `wapiti -u https://target --scope folder --max-scan-time 1800 -p http://127.0.0.1:8080 -f json -o wapiti.json`
- Área autenticada por cookie: `wapiti -u https://target -c cookies.json --scope folder -f json -o wapiti.json`

### Regras de uso

- Limite o `--scope` para não sair do alvo autorizado. `domain` é o teto; `page`
  e `folder` seguram o crawl onde você quer.
- Passe `-c`/`-H` (ou `-a`/`--auth-method`) para cobrir área autenticada dentro
  do escopo. Sem sessão, o wapiti só vê o app deslogado.
- Trate os achados como hipóteses. O wapiti dá falso-positivo; confirme no proxy
  antes de reportar.
- Comece com `-S` conservador e módulos focados; só suba a agressividade depois
  de entender o alvo e com budget de ruído para isso.
- Use `--flush-session` quando mudar flags relevantes, senão ele reaproveita o
  estado do crawl anterior e você compara maçã com laranja.

### Encadeamento com o resto do fluxo

- A entrada é a URL raiz do app in-scope; a saída JSON vira lista de candidatos.
- XSS que o wapiti levanta você reconfirma no dalfox; parâmetros interessantes
  você aprofunda no arjun e no fuzzing manual; o que o nuclei não pegou por
  template, o wapiti às vezes pega por injeção cega.

Em caso de dúvida, consulte web_search com o nome da ferramenta e a flag em questão.

## Evidência a capturar

- Saída bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versão da ferramenta.
- A request/response no proxy que confirma cada candidato escalado.
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada

Lista de vulnerabilidades web candidatas com URL, parâmetro e payload,
registrada como findings para validação manual antes de reportar.
