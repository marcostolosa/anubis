---
name: sqlmap
description: Sintaxe de alvo do sqlmap, execução não interativa e fluxos comuns de validação/enumeração.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/sqlmap.md
---

# Playbook CLI do sqlmap

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe de alvo do sqlmap, execução não interativa e fluxos comuns de
validação/enumeração.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/sqlmapproject/sqlmap/wiki/usage
- https://sqlmap.org

Sintaxe canônica:
`sqlmap -u "<target_url_with_params>" [options]`

Flags de alto sinal:
- `-u, --url <url>` URL alvo
- `-r <request_file>` entrada de request HTTP bruto
- `-p <param>` testa parâmetro(s) específico(s)
- `--batch` modo não interativo
- `--level <1-5>` profundidade dos testes
- `--risk <1-3>` perfil de risco do payload
- `--threads <n>` concorrência
- `--technique <letters>` seleção de técnica
- `--forms` parseia e testa formulários da página alvo
- `--cookie <cookie>` e `--headers <headers>` contexto autenticado
- `--timeout <seconds>` e `--retries <n>` estabilidade de transporte
- `--tamper <scripts>` evasão de WAF/filtro de entrada
- `--random-agent` randomiza o user-agent
- `--ignore-proxy` ignora o proxy configurado
- `--dbs`, `-D <db> --tables`, `-D <db> -T <table> --columns`, `-D <db> -T <table> -C <cols> --dump`
- `--flush-session` limpa o estado de scan em cache

Baseline seguro para agente em automação:
`sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5 --timeout 10 --retries 1 --random-agent`

Padrões comuns:
- Checagem baseline de injeção:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5`
- Teste de parâmetro POST:
  `sqlmap -u "https://target.tld/login" --data "user=admin&pass=test" -p pass --batch --level 2 --risk 1`
- Teste dirigido por formulário:
  `sqlmap -u "https://target.tld/login" --forms --batch --level 2 --risk 1 --random-agent`
- Enumerar DBs:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch --dbs`
- Enumerar tabelas da DB:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch -D appdb --tables`
- Dumpar colunas selecionadas:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch -D appdb -T users -C id,email,role --dump`

Regras críticas de correção:
- Sempre inclua `--batch` em automação para evitar prompts interativos.
- Mantenha o parâmetro alvo explícito com `-p` quando possível.
- Use `--flush-session` ao retestar depois de mudanças de request/profile.
- Comece conservador (`--level 1-2`, `--risk 1`) e escale só quando necessário.

Regras de uso:
- Mantenha o contexto autenticado (`--cookie`/`--headers`) alinhado com o estado da validação manual.
- Prefira extração estreita (`-D/-T/-C`) em vez de comportamento de dump amplo de primeira.
- Não use `-h`/`--help` durante a execução normal, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se os resultados conflitarem com o teste manual, rode de novo com `--flush-session`.
- Se estiver bloqueado por filtragem/WAF, reduza `--threads` e teste cadeias de `--tamper` específicas.
- Se a detecção inicial perder uma injeção provável, suba `--level`/`--risk` gradualmente.

Em caso de dúvida, consulte web_search com:
`site:github.com/sqlmapproject/sqlmap/wiki/usage sqlmap <flag>`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
