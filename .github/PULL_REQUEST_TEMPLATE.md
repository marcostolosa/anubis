## O que muda

Descreva o que este PR faz e por quê. Linke a issue, se houver (ex: `Closes #12`).

## Tipo

- [ ] Correção de bug
- [ ] Feature nova
- [ ] Skill nova ou alteração de skill
- [ ] Refatoração / limpeza
- [ ] Documentação
- [ ] Infra / CI

## Como testei

Comandos rodados e resultado. Marque o que passou:

- [ ] `ruff check anubis tests`
- [ ] `mypy anubis`
- [ ] `pytest -q`
- [ ] Frontend (`npm run lint && npm run build`), se aplicável

## Impacto em segurança

Mexe no guard, no escopo/RoE ou no isolamento do sandbox? Se sim, explique o que muda e
por que continua seguro.

## Checklist

- [ ] Sem segredo/credencial/alvo real no diff.
- [ ] Teste cobrindo a mudança (falha sem ela, passa com ela).
- [ ] Skills alteradas mantêm frontmatter e as cinco seções obrigatórias.
