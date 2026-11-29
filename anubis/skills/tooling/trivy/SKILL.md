---
name: trivy
description: "Scanner all-in-one com o trivy: vulnerabilidades de dependencias, misconfig de IaC/containers e segredos em filesystem, imagem ou repo, com saida JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do trivy

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Auditar dependencias vulneraveis, misconfiguracao de infraestrutura e segredos em codigo/imagens dentro de teste white-box autorizado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://trivy.dev/latest/docs/
- https://github.com/aquasecurity/trivy

Sintaxe canonica:
`trivy <fs|image|repo|config> <alvo> [flags]`

Flags de alto sinal:
- `fs <path> filesystem`
- `image <ref> imagem de container`
- `repo <url> repositorio`
- `--scanners <vuln,secret,misconfig> seletor`
- `--severity <HIGH,CRITICAL> filtro`
- `-f <json|sarif|table> formato`
- `-o <file> saida`
- `--exit-code <n> p/ gate de CI`
- `--download-db-only atualiza a base de vulns`

Baseline seguro para agente em automacao:
`trivy fs /workspace --scanners vuln,secret,misconfig --severity HIGH,CRITICAL -f json -o trivy.json`

Padroes comuns:
- Codigo-fonte: `trivy fs /workspace --scanners vuln,secret,misconfig -f json -o trivy.json`
- Imagem de container: `trivy image <repo:tag> --severity HIGH,CRITICAL -f json -o trivy_img.json`

Regras de uso:
- Atualize a base com `trivy --download-db-only` quando a imagem estiver desatualizada.
- Filtre por `--severity` para focar no que importa no entregavel.
- Correlacione CVEs com a versao real do componente antes de reportar.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de CVEs/misconfig/segredos com severidade e componente afetado, registrada como findings priorizados.
