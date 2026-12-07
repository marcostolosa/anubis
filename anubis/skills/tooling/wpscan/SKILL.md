---
name: wpscan
description: "Enumeração e teste de WordPress com o WPScan: versão do core, plugins e temas vulneráveis, usuários e brute de senha, quando o alvo roda WordPress."
license: Apache-2.0
metadata:
  author: anubis
  category: scanner
---

# Playbook CLI do WPScan

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Bateu num alvo fora de escopo, para na hora.

## Quando usar

Quando o fingerprint (whatweb/nuclei) apontar **WordPress**. O WPScan enumera a
versão do core, os plugins e temas instalados (cruzando com CVEs conhecidos), os
usuários válidos e, se o engajamento autorizar, faz brute de senha. É a
ferramenta certa para transformar "é WordPress" em "é WordPress com o plugin X na
versão Y, que tem CVE Z".

Casos típicos:
- Mapear a superfície de um WordPress: core, plugins, temas, usuários.
- Priorizar plugins/temas vulneráveis para escalar.
- Testar credenciais contra wp-login ou XML-RPC, quando há autorização e wordlist.

## Pré-requisitos / escopo

- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o host
  in-scope.
- `wpscan` disponível no sandbox. Confirme com `wpscan --version`.
- Para dados de vulnerabilidade atualizados: `--api-token <TOKEN>` (WPScan API,
  opcional). Sem token, a enumeração funciona, mas sem o feed de CVE: você vê as
  versões, não a lista de CVE associada.
- Para brute de senha: autorização explícita no RoE e consciência do risco de
  lockout da conta.

## Procedimento

```
wpscan --url https://<alvo>                              # deteccao basica
wpscan --url https://<alvo> --enumerate vp,vt,u          # plugins/temas vulneraveis + usuarios
wpscan --url https://<alvo> --enumerate ap,at,u --plugins-detection aggressive
wpscan --url https://<alvo> --api-token <TOKEN>          # inclui o feed de CVE
# Brute de senha (so se autorizado; cuidado com lockout):
wpscan --url https://<alvo> -U admin,users.txt -P rockyou.txt --max-threads 5
```

Variações úteis (todas com flags reais):

```
wpscan --url https://<alvo> -f json -o wpscan.json       # saida JSON para o pipeline
wpscan --url https://<alvo> --proxy http://127.0.0.1:8080  # pelo proxy de evidencia
wpscan --url https://<alvo> --random-user-agent          # varia o UA entre requisicoes
wpscan --url https://<alvo> --stealthy                   # perfil mais discreto (passivo + UA aleatorio)
wpscan --url https://<alvo> --detection-mode passive     # so deteccao passiva, sem forcar requisicoes
wpscan --url https://<alvo> --disable-tls-checks         # alvo com TLS quebrado dentro do escopo
# Brute controlado, via XML-RPC e com throttle:
wpscan --url https://<alvo> -U admin -P senhas.txt --password-attack xmlrpc --throttle 500 --max-threads 5
```

Regras de uso:
- `vp`/`vt` = só vulneráveis; `ap`/`at` = todos (muito mais barulho). Comece pelo
  vulnerável e abra para todos só se precisar do inventário completo.
- `--plugins-detection aggressive` acha plugin que a detecção passiva não vê, ao
  custo de disparar muita requisição; use com budget de ruído para isso.
- Brute de senha só com autorização explícita. Use `--throttle` e poucas threads
  (`--max-threads`) para não travar contas nem derrubar o alvo. Avalie
  `--password-attack xmlrpc` quando o wp-login tiver proteção ou rate limit.
- Roteie pelo proxy quando configurado (`--proxy http://127.0.0.1:8080`) para
  capturar a evidência.
- `--stealthy` e `--detection-mode passive` reduzem o rastro quando a fase exige
  discrição, aceitando menos cobertura em troca.
- Salve em JSON (`-f json -o`) quando a saída for alimentar o resto do fluxo.

Encadeamento com o resto do fluxo:
- A entrada vem do fingerprint que apontou WordPress; a saída (plugins/temas com
  versão e CVE) prioriza o que escalar via nuclei (template específico do CVE) ou
  exploração direta.
- Usuários enumerados alimentam o brute; credenciais obtidas alimentam o acesso
  autenticado e o pós-exploração.

## Evidência a capturar

- Versão do core/plugin/tema mais o CVE/refs, o usuário enumerado ou a credencial
  obtida; a request/response que confirma, com timestamp, vinculada ao finding.
- O comando exato e a versão da ferramenta.

## Saída esperada

Inventário do WordPress (core/plugins/temas com versão e CVEs), usuários válidos
e, se autorizado, credenciais, priorizados por impacto e registrados no grafo.
