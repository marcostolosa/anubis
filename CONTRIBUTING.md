# Contribuindo com o 4NUB15

Obrigado pelo interesse. Este guia cobre como rodar o projeto localmente, o padrão de
código e como abrir um PR que passa no CI de primeira.

## Antes de tudo: uso autorizado

O 4NUB15 é um tool ofensivo. Qualquer contribuição (código, skill, exemplo, teste) assume
uso autorizado: nada de PoC contra alvos de terceiros, nada de credencial real, nada de
payload apontando pra sistema que você não possui ou não tem autorização por escrito pra
testar. Alvos de teste vão em `guinea_pigs/` (laboratório proposital) ou em hosts locais.

## Setup de desenvolvimento

Precisa de Python 3.12+ e, pro sandbox/portal, Docker.

```bash
git clone https://github.com/marcostolosa/anubis
cd anubis
python -m pip install --upgrade pip
pip install -e ".[dev,sandbox,db,portal]"
```

Frontend do portal (opcional, só se mexer na UI):

```bash
cd anubis/portal/frontend
npm ci
```

## Antes de abrir o PR

Rode o que o CI roda. Tem que estar tudo verde:

```bash
ruff check anubis tests        # lint
mypy anubis                    # tipos
pytest -q                      # testes
```

Se mexeu no frontend:

```bash
cd anubis/portal/frontend && npm run lint && npm run build
```

Também dá pra usar o atalho do Makefile (`make test`).

## Padrão de código

- **Python:** siga o que o `ruff` e o `mypy` pedem. Sem suprimir warning sem motivo
  documentado no próprio código.
- **Teste junto:** feature nova ou correção de bug vem com teste que falha sem a mudança
  e passa com ela. Não derrube cobertura sem justificar.
- **Sem segredo no commit:** nada de API key, token, `.env`. Use `.env.example` como molde.

## Skills

As skills ficam em `anubis/skills/<familia>/<nome>/SKILL.md` e são descobertas pelo loader.
Cada SKILL.md tem:

- Frontmatter YAML: `name`, `description` (entre aspas se tiver `:`), `license`,
  `metadata.author`, `metadata.category`.
- Blockquote de autorização logo após o H1.
- As cinco seções obrigatórias, nos títulos exatos: `## Quando usar`,
  `## Pré-requisitos / escopo`, `## Procedimento`, `## Evidência a capturar`,
  `## Saída esperada`.

`tests/test_skills_loader.py` e os testes de estrutura travam isso: se o formato quebrar,
o CI reprova.

## Commits e PR

- Mensagens de commit no imperativo, descrevendo o "o quê" e o "porquê".
- Um PR por assunto. PR pequeno é revisado rápido.
- Descreva o que mudou, como testou e qualquer impacto em RoE/guard/sandbox.
- Linke a issue relacionada, se houver.

## Reportando bug ou pedindo feature

Use os templates de issue. Para **falha de segurança no próprio 4NUB15**, não abra issue
pública: siga o [SECURITY.md](SECURITY.md).
