---
name: wafw00f
description: "Deteccao e fingerprint de WAF/IPS com o wafw00f antes de scans ativos, com saida estruturada."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do wafw00f

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Descobrir se o alvo esta atras de um WAF e qual, para ajustar taxa, evasao e expectativa de bloqueio antes do teste ativo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/EnableSecurity/wafw00f

Sintaxe canonica:
`wafw00f <url> [flags]`

Flags de alto sinal:
- `-a testa todas as assinaturas`
- `-o <file> saida`
- `-f <json|csv|text> formato`
- `-l lista os WAFs detectaveis`
- `-v verbose`
- `-i <file> lista de alvos`
- `-H <file> headers custom`
- `-p <proxy> proxy`

Baseline seguro para agente em automacao:
`wafw00f https://target -a -f json -o wafw00f.json`

Padroes comuns:
- Deteccao completa: `wafw00f https://target -a -f json -o wafw00f.json`
- Varios alvos: `wafw00f -i hosts.txt -a -f json -o wafw00f.json`

Regras de uso:
- Rode antes de scanners ativos; um WAF muda a estrategia de taxa e evasao.
- Se houver WAF, reduza rate e considere skills de bypass autorizadas.
- Registre o WAF detectado como atributo do alvo.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
WAF/IPS detectado (ou ausencia), registrado como atributo do alvo e usado para calibrar os proximos scans.
