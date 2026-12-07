---
name: wafw00f
description: "Deteccao e fingerprint de WAF/IPS com o wafw00f antes de qualquer scan ativo, com saida estruturada, para calibrar taxa, evasao e expectativa de bloqueio."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do wafw00f

> Uso autorizado apenas. Tudo aqui vale somente dentro do escopo e das regras de
> engajamento carregados em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Logo no inicio de todo teste web, antes de disparar scanner ativo, fuzzer ou brute. A
pergunta que o wafw00f responde e dupla: tem WAF na frente? e qual? Essa resposta muda
toda a estrategia seguinte, porque com WAF no caminho um scan agressivo so queima seu IP,
gera bloqueio e contamina os resultados com falsos negativos. Saber o produto especifico
(Cloudflare, Akamai, AWS WAF, F5, Imperva, ModSecurity etc.) ainda te diz quais tecnicas
de evasao tem chance real.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo precisa
  estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/EnableSecurity/wafw00f

Sintaxe canonica:
`wafw00f <url> [flags]`

Flags de alto sinal:
- `-a` testa todas as assinaturas em vez de parar no primeiro match (importante quando ha
  WAF em camadas, ex: CDN + WAF de aplicacao).
- `-o <file>` grava a saida em arquivo.
- `-f <json|csv|text>` formato de saida; use `json` para o grafo consumir.
- `-l` lista todos os WAFs que a ferramenta sabe detectar.
- `-v` verbose (`-vv`/`-vvv` aumentam o detalhe das requisicoes e dos testes).
- `-i <file>` le uma lista de alvos de arquivo.
- `-H <file>` usa headers customizados de um arquivo (cookie de sessao, host override).
- `-p <proxy>` roteia por proxy.
- `-r` nao segue redirect (util quando o redirect leva pra outra origem e confunde a deteccao).

Baseline seguro para agente em automacao:
`wafw00f https://target -a -f json -o wafw00f.json`

Padroes comuns:
- Deteccao completa: `wafw00f https://target -a -f json -o wafw00f.json`
- Varios alvos: `wafw00f -i hosts.txt -a -f json -o wafw00f.json`
- Com sessao/headers: `wafw00f https://target -a -H headers.txt -f json -o wafw00f.json`

Como interpretar: "No WAF detected" nao e garantia de ausencia de WAF, e so ausencia de
assinatura conhecida. Alguns WAFs ficam em modo passivo ou so reagem a payload malicioso;
nesses casos a confirmacao real vem quando um scan posterior comeca a tomar bloqueio. Ja
"Generic Detection" indica que algo filtra, mas o produto nao foi fingerprintado. Registre
os dois casos como atributo do alvo, nao so o nome do produto quando ele sai limpo.

Regras de uso:
- Rode ANTES de scanners ativos; um WAF muda a estrategia de taxa e evasao por completo.
- Se houver WAF, reduza a taxa dos proximos scans e considere as skills de bypass
  autorizadas antes de insistir no fluxo normal.
- Registre o WAF detectado como atributo do alvo no grafo, para que as skills seguintes
  (nuclei, fuzzing, brute) ja partam calibradas.
- Teste tanto o dominio raiz quanto subdominios e a origem direta quando conhecida: e
  comum o WAF proteger so o front e a origem (IP real) ficar exposta sem filtro.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``), com o
  WAF (ou a ausencia/deteccao generica) gravado como atributo do alvo.

## Saída esperada
WAF/IPS detectado (produto nomeado, deteccao generica, ou ausencia de assinatura),
registrado como atributo do alvo e usado para calibrar a taxa e a evasao dos proximos scans.
