---
name: trufflehog
description: "Caca a segredos verificados com o trufflehog em filesystem, git, GitHub, GitLab, Docker e buckets: confirma se a credencial esta ativa (verified) e emite JSON para triagem."
license: Apache-2.0
metadata:
  author: anubis
  category: secrets
---

# Playbook CLI do trufflehog

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando eu quero mais do que "parece um segredo": quero saber se o segredo ainda
funciona. O trufflehog detecta a credencial e, para centenas de tipos, faz uma
checagem ativa contra a API do provedor para dizer se esta viva (verified). Isso
transforma um achado especulativo em prova de impacto: uma chave AWS verified e
acesso real, nao hipotese.

Puxo essa skill para:
- Varrer codigo, historico git ou buckets autorizados buscando credencial exposta.
- Separar o joio do trigo com `--only-verified`: entregar so o que esta ativo.
- Correlacionar com o gitleaks (que e forte em regra e historico) para fechar a
  cobertura de secrets do engajamento.

Atencao de escopo: a verificacao ativa faz uma requisicao de rede ao provedor da
credencial. Isso e autorizado para validar o impacto, mas use com consciencia do
perfil de ruido; se a regra do engajamento proibir qualquer toque externo, rode
com `--no-verification` e marque o achado como nao verificado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- trufflehog instalado (`trufflehog --version`). Para fontes remotas (github,
  gitlab), credencial/token de leitura quando o recurso exigir.

## Procedimento
Docs oficiais:
- https://github.com/trufflesecurity/trufflehog

Sintaxe canonica:
`trufflehog <filesystem|git|github|s3> <alvo> [flags]`

A fonte (primeiro argumento) decide de onde ele le. Alem de `filesystem`, `git`,
`github` e `s3`, o trufflehog tambem fala `gitlab`, `docker`, `gcs` e `stdin`,
entre outras. Escolher a fonte certa evita gambiarra: para um repo remoto use
`git`/`github` em vez de clonar na mao e varrer o filesystem.

Flags de alto sinal:
- `filesystem <path>` varre arquivos locais no caminho informado.
- `git <uri>` varre um repositorio git (aceita `file:///caminho` para repo local).
- `github --repo <url>` varre um repo remoto no GitHub (`--org <nome>` para uma
  organizacao inteira).
- `--only-verified` entrega so os segredos confirmados ativos (menos ruido no
  entregavel).
- `--results=verified,unknown` filtra por categoria de resultado (verified,
  unknown, unverified, filtered_unverified); controle mais fino que o
  `--only-verified`.
- `--no-verification` desliga a checagem ativa (nenhum toque externo; util quando
  a RoE proibe requisicao ao provedor).
- `--json` emite JSONL (um objeto por linha), formato certo para pipeline.
- `--no-update` impede o auto-update do binario no meio da operacao (ambiente
  controlado e reproduzivel).
- `--concurrency <n>` ajusta o paralelismo (equilibra velocidade e carga).
- `--since-commit <hash>` (fonte git) limita a varredura a partir de um commit.
- `--branch <nome>` (fonte git) restringe a um branch especifico.
- `--include-detectors <lista>` / `--exclude-detectors <lista>` liga/desliga
  detectores por nome, para focar ou cortar ruido conhecido.

Baseline seguro para agente em automacao:
`trufflehog filesystem /workspace --only-verified --json --no-update > trufflehog.json`

Padroes comuns:
- Filesystem verificado: `trufflehog filesystem /workspace --only-verified --json > trufflehog.json`
- Historico git: `trufflehog git file:///repo --only-verified --json > trufflehog_git.json`
- Repo remoto no GitHub: `trufflehog github --repo https://github.com/org/repo --only-verified --json > trufflehog_gh.json`
- Sem toque externo (so deteccao): `trufflehog filesystem /workspace --no-verification --json > trufflehog_raw.json`

Regras de uso:
- Prefira `--only-verified` nos entregaveis: reduz drasticamente o falso positivo
  e foca no que tem impacto comprovado.
- Nunca exfiltre o segredo. Registre o tipo do detector, o local (arquivo/linha
  ou commit) e o status de verificacao; o valor em si nao vai pro relatorio.
- Combine com o gitleaks: use o gitleaks para amplitude (regra e historico) e o
  trufflehog para profundidade (confirmar que esta ativo).
- Para todo segredo verified, recomende rotacao imediata: um achado ativo e
  exposicao em curso, nao um apontamento teorico.
- Em ambiente controlado, `--no-update` garante versao fixa e resultado
  reproduzivel entre execucoes.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta (`trufflehog --version`),
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``), com
  tipo do detector, local e status de verificacao.

## Saída esperada
Segredos (idealmente verified) com tipo, local e status de verificacao,
registrados como findings, com recomendacao de rotacao imediata para cada
credencial confirmada ativa.
