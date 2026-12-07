---
name: bandit
description: "Analise estatica de seguranca para codigo Python com o bandit, varrendo a AST atras de padroes inseguros, com controle fino de severidade e confianca e relatorio em JSON para automacao."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do bandit

> Uso autorizado apenas. Nada aqui vale fora do escopo e das Regras de Engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo = para na hora.

## Quando usar
Use em teste white-box de codigo Python para flagrar padroes inseguros que aparecem na
estrutura do codigo: injecao de comando e de SQL, desserializacao perigosa (pickle,
yaml.load inseguro), uso de `subprocess` com `shell=True`, `eval`/`exec`, criptografia
fraca (MD5, DES), binds em `0.0.0.0`, segredos chumbados e verificacao de TLS desligada.
O bandit percorre a AST de cada arquivo e casa contra um catalogo de plugins de teste,
cada um com um ID (os `B1xx` a `B7xx`), entao e rapido e cobre o repertorio classico de
ma pratica em Python.

Encaixa cedo no fluxo de revisao de fonte, como varredura ampla antes de ir fundo a mao
nos trechos sensiveis.

## Pré-requisitos / escopo
- Escopo e autorizacao validos em ``anubis.guard.scope``. O alvo precisa estar in-scope
  antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- O codigo nao precisa executar nem importar: o bandit e puramente estatico sobre a AST,
  entao funciona mesmo sem o ambiente da aplicacao montado.

## Procedimento
Docs oficiais:
- https://bandit.readthedocs.io/
- https://github.com/PyCQA/bandit

Sintaxe canonica:
`bandit -r <path> [flags]`

Flags de alto sinal:
- `-r <path>` varre o caminho recursivamente (sem `-r` ele so olha o arquivo apontado).
- `-f <json|sarif|txt|html|csv>` escolhe o formato do relatorio.
- `-o <file>` grava a saida em arquivo.
- `-l` eleva o piso de severidade reportada; cada repeticao sobe um nivel (`-l` media+,
  `-ll` alta). O mesmo vale para `-i` na confianca.
- `-ll` atalho pratico para so severidade media para cima.
- `-ii` atalho para so confianca media para cima.
- `-x <dirs>` exclui caminhos da varredura (testes, venv, migrations).
- `-s <IDs>` pula testes especificos por ID (ex.: `-s B101` para ignorar assert).
- `-t <IDs>` roda apenas os testes listados, util para caca dirigida a uma classe.
- `-c <file>` aponta um arquivo de configuracao (`.bandit`/yaml) com perfis e exclusoes.
- `--severity-level <low|medium|high>` e `--confidence-level <low|medium|high>`
  alternativa explicita aos atalhos `-l`/`-i`.

Baseline seguro para agente em automacao:
`bandit -r /workspace -f json -o bandit.json -ll -ii`

Padroes comuns:
- Scan padrao focado em media+: `bandit -r /workspace -f json -o bandit.json -ll`
- Excluindo testes e venv: `bandit -r /workspace -x /workspace/tests,/workspace/.venv -f json -o bandit.json -ll`
- Caca dirigida a desserializacao/injecao por ID: `bandit -r /workspace -t B301,B602,B608 -f json -o bandit_targeted.json`
- Usando config do projeto: `bandit -r /workspace -c /workspace/.bandit -f json -o bandit.json`

Entendendo severidade e confianca (os dois eixos do bandit):
- Severidade e o impacto estimado do problema; confianca e o quanto o bandit acredita
  que aquilo e mesmo um achado e nao falso positivo. Os dois sao independentes.
- `-ll -ii` corta o grosso do ruido (baixa severidade e baixa confianca), mas pode
  esconder achado real de alta severidade com confianca media-baixa: numa passada
  completa de evidencia, rode tambem sem os filtros e guarde o JSON bruto.

Regras de uso:
- Use `-ll -ii` para cortar ruido no entregavel, mantendo o scan completo como evidencia.
- O bandit tem falso positivo conhecido (ex.: B101 em assert, B404/B603 em subprocess
  legitimo): valide cada achado no codigo antes de reportar como finding.
- Combine com opengrep para cobertura de regras mais ampla e com regras de taint que o
  bandit nao faz; os dois se complementam em Python.
- Ajuste exclusoes (`-x`) com cuidado: excluir `tests/` e razoavel, mas codigo de teste
  as vezes guarda credencial real.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta junto do comando exato que a gerou.
- Timestamp e versao da ferramenta.
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de issues de seguranca em Python com arquivo, linha, ID do teste, severidade e
confianca, cada uma validada no codigo e registrada como finding.
