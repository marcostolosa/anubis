# Portal do Consultor (4NUB15)

Interface web pela qual os consultores operam o 4NUB15/ANUBIS. Backend FastAPI
(`anubis.portal`) servindo a API e o build do frontend React + Vite + TypeScript
+ Tailwind, com o Graph of Agents renderizado em three.js.

O portal **reaproveita** o motor existente e **nunca contorna o guard**: toda RoE
vira um arquivo de escopo que `anubis.core.runner.execute_scan` revalida de forma
independente (`require_authorization`).

## Funcionalidades (MVP)

1. Auth local (usuario/senha com hash Argon2id, sessao por token Bearer assinado,
   papeis consultor/admin, uma organizacao).
2. Engajamentos com a RoE do guard (cliente, in_scope, out_of_scope, janela,
   timezone, authorized_by) persistidos em JSON e integrados a
   `anubis.guard.scope.Scope`.
3. Disparo de scan por engajamento (alvo + modo quick/balanced/deep) rodando
   `execute_scan` em background. Todo scan exige RoE valida.
4. Run ao vivo: hero em three.js do Graph of Agents em 3D (orchestrator + workers
   + findings), alimentado pelo dual-graph (`runs_dir/<run>/graph.json`), com
   cobertura e findings em tempo real (polling).
5. Findings (severidade/CVSS/OWASP) e download de relatorio via
   `anubis.report.engine.export` (sarif/md/json/csv/html/pdf).

## Como rodar localmente

Backend (FastAPI + motor):

```bash
pip install -e ".[dev,portal]"
python -m anubis.portal            # http://127.0.0.1:8000
```

No primeiro acesso, crie a conta inicial (vira admin) pela tela de login.

Frontend em dev (hot reload, com proxy para a API):

```bash
cd anubis/portal/frontend
npm install
npm run dev                        # http://localhost:5173 (proxy /api -> :8000)
```

Build de producao (o FastAPI passa a servir tudo em :8000):

```bash
cd anubis/portal/frontend
npm run build                      # gera anubis/portal/frontend/dist
```

## Configuracao (env, prefixo `ANUBIS_PORTAL_`)

| Variavel | Padrao | Descricao |
|---|---|---|
| `ANUBIS_PORTAL_DATA_DIR` | `anubis_portal_data` | Estado do portal (usuarios, engajamentos, scans). |
| `ANUBIS_PORTAL_SECRET_KEY` | efemero | Chave de assinatura dos tokens de sessao (fixe em producao). |
| `ANUBIS_PORTAL_SESSION_MAX_AGE` | `43200` | Validade do token (s). |
| `ANUBIS_PORTAL_CORS_ORIGINS` | `[]` | Origens CORS para dev (ex.: `["http://localhost:5173"]`). |
| `ANUBIS_PORTAL_MAX_CONCURRENT_SCANS` | `2` | Scans simultaneos em background. |

A config do motor continua em `ANUBIS_*` (ver `anubis.config.settings`).
