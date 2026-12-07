---
name: trivy
description: "Scanner tudo-em-um com o trivy: vulnerabilidades de dependencia, ma configuracao de IaC e de containers, e segredos chumbados, varrendo filesystem, imagem de container ou repositorio e entregando saida JSON para automacao."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do trivy

> Uso autorizado apenas. Nada aqui vale fora do escopo e das Regras de Engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo = para na hora.

## Quando usar
Puxe o trivy em teste white-box autorizado quando precisar cobrir, num comando so, tres
frentes de uma vez: dependencias vulneraveis (CVE em pacotes de SO e de linguagem),
ma configuracao de infraestrutura e de containers, e segredos deixados no codigo ou nas
imagens. E a ferramenta de primeira passada porque amarra esses tres scanners com uma
base de vulns propria e saida estruturada, poupando rodar tres utilitarios separados.

Casos tipicos: auditar o fonte de uma aplicacao antes de ir fundo, rastrear CVE numa
imagem de container entregue pelo cliente, ou varrer um repositorio recem-clonado atras
de segredo e dependencia podre.

## Pré-requisitos / escopo
- Escopo e autorizacao validos em ``anubis.guard.scope``. O alvo precisa estar in-scope
  antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP (a atualizacao da
  base de vulns puxa dados da rede).
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- A base de vulns precisa estar razoavelmente atual; sem acesso de rede, use uma base
  ja baixada no sandbox e registre a data dela no relatorio.

## Procedimento
Docs oficiais:
- https://trivy.dev/latest/docs/
- https://github.com/aquasecurity/trivy

Sintaxe canonica:
`trivy <fs|image|repo|config> <alvo> [flags]`

Escolha do subcomando (cada um define o que o trivy enxerga):
- `fs <path>` varre um diretorio de filesystem, tipico para codigo-fonte ja no sandbox.
- `image <ref>` varre uma imagem de container (local ou de registry), por camada.
- `repo <url>` clona e varre um repositorio remoto.
- `config <path>` foca so em ma configuracao de IaC (Terraform, Dockerfile, Kubernetes,
  etc.), sem olhar dependencia nem segredo.

Flags de alto sinal:
- `--scanners <vuln,secret,misconfig,license>` seleciona quais scanners rodar; combine
  com virgula.
- `--severity <UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL>` filtra o que entra no resultado.
- `-f <json|sarif|table|cyclonedx|spdx>` formato de saida (`-f` e atalho de `--format`).
- `-o <file>` grava a saida em arquivo (`--output`).
- `--exit-code <n>` faz o trivy sair com codigo nao-zero quando ha achado, util para
  gate de CI.
- `--ignore-unfixed` descarta vulns sem correcao disponivel, reduzindo o que nao da para
  acionar.
- `--download-db-only` so atualiza a base de vulns e nao varre nada.
- `--offline-scan` nao tenta buscar metadado na rede durante o scan (use com base ja
  baixada).
- `--skip-dirs <dirs>` / `--skip-files <files>` exclui caminhos irrelevantes.

Baseline seguro para agente em automacao:
`trivy fs /workspace --scanners vuln,secret,misconfig --severity HIGH,CRITICAL -f json -o trivy.json`

Padroes comuns:
- Codigo-fonte, as tres frentes: `trivy fs /workspace --scanners vuln,secret,misconfig -f json -o trivy.json`
- Imagem de container por severidade: `trivy image <repo:tag> --severity HIGH,CRITICAL -f json -o trivy_img.json`
- So acionavel (ignora o que nao tem fix): `trivy fs /workspace --scanners vuln --ignore-unfixed -f json -o trivy_fix.json`
- So ma configuracao de IaC: `trivy config /workspace -f json -o trivy_cfg.json`
- Saida SARIF para pipeline: `trivy fs /workspace -f sarif -o trivy.sarif`

Regras de uso:
- Atualize a base com `trivy --download-db-only` quando ela estiver desatualizada; uma
  base velha gera falso negativo silencioso em CVE recente.
- Filtre por `--severity` para focar no que importa no entregavel, mas guarde o scan
  completo como evidencia bruta.
- Correlacione cada CVE com a versao real do componente antes de reportar: o trivy marca
  por intervalo de versao e ocasionalmente aponta algo que a versao instalada ja corrige.
- Para segredo, confirme que e credencial viva e nao placeholder ou exemplo antes de
  classificar como finding de alto impacto.
- `--ignore-unfixed` ajuda a priorizar, mas a vuln sem fix continua existindo: registre-a
  mesmo quando filtrada do resultado principal.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta junto do comando exato que a gerou.
- Timestamp e versao da ferramenta, mais a data da base de vulns usada.
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de CVEs, ma configuracao e segredos com severidade, componente e versao afetada,
registrada como findings priorizados e cruzada com a versao real do software em uso.
