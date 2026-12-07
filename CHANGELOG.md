# Changelog

Todas as mudanças relevantes do 4NUB15 ficam aqui. O formato segue o
[Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto usa
[versionamento semântico](https://semver.org/lang/pt-BR/).

## [Não lançado]

### Adicionado
- `SECURITY.md`, `CONTRIBUTING.md`, templates de issue/PR e `dependabot.yml`.

## [0.0.1] - 2026-12-07

Primeira versão pública.

### Adicionado
- **Orquestrador de agentes:** master coordena planner, researcher, recon, exploit,
  post-exploit, reporter e retester, que trabalham em paralelo e compartilham descobertas.
- **Ferramentas reais em sandbox Docker:** arsenal de recon, web, SAST, segredos, AD,
  cloud, privesc e browser, isolado do host do operador.
- **Guard (governança):** revalida todo comando contra a RoE/escopo; barra destino fora
  do escopo (inclusive IP codificado e DNS rebinding) e pausa ações de alto impacto pra
  aprovação do operador.
- **Estado durável:** dual-graph de assets, tarefas e findings com cobertura, e proxy de
  evidência gravando o tráfego.
- **Retester e viewer:** re-scan do mesmo alvo reaproveita o contexto do teste anterior;
  viewer ao vivo do run na CLI.
- **Relatórios:** exportação em MD/JSON/CSV/SARIF/HTML/PDF e envio ao SysReptor.
- **Duas interfaces, um motor:** Portal do Consultor (FastAPI + React) e CLI self-hosted.
- **Biblioteca de skills** por família (recon, web, cloud, protocolo, framework, análise,
  coordenação, orquestração, tooling e outras), descobertas automaticamente pelo loader.
- **Imagem do sandbox no GHCR** (`ghcr.io/marcostolosa/anubis-sandbox`), pública, para
  baixar no primeiro run em vez de buildar localmente.
- **CI:** ruff, mypy, pytest com cobertura, scan do SonarCloud e build do frontend.

[Não lançado]: https://github.com/marcostolosa/anubis/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/marcostolosa/anubis/releases/tag/v0.0.1
