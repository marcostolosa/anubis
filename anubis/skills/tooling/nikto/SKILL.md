---
name: nikto
description: "Baseline de servidor web com o Nikto: arquivos e scripts perigosos conhecidos, versões defasadas, misconfigs e headers ausentes, como varredura ampla antes do teste direcionado."
license: Apache-2.0
metadata:
  author: anubis
  category: scanner
---

# Playbook CLI do Nikto

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Bateu num alvo fora de escopo, para na hora.

## Quando usar

Para levantar rápido o estado de um servidor web (HTTP/HTTPS): arquivos e
diretórios perigosos conhecidos, scripts default que ninguém removeu, versões
velhas de software, headers de segurança ausentes e misconfigs clássicas. É uma
varredura de baseline, ampla e assinada por banco de dados, boa para o primeiro
retrato do servidor antes de ir no detalhe.

É barulhento por natureza: bate em centenas de caminhos conhecidos e deixa rastro
claro no log. Use em teste autorizado, não em operação stealth. Complementa o
nuclei, que é mais atual e trabalha por template; onde o Nikto pesa no histórico
e no conhecido, o nuclei pesa no CVE recente.

## Pré-requisitos / escopo

- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o host
  precisa estar in-scope.
- `nikto` disponível no sandbox. Confirme com `nikto -Version`.
- Roteie pelo proxy de evidência quando configurado
  (`-useproxy http://127.0.0.1:8080`), para capturar a resposta que confirma cada
  item.
- Perfil de ruído coerente com o barulho que o Nikto gera: não combine com uma
  fase que exija discrição.

## Procedimento

```
nikto -h https://<alvo>                         # scan padrao (segue a porta/esquema)
nikto -h <alvo> -ssl -port 443                  # forca TLS numa porta
nikto -h https://<alvo> -Tuning 123bde          # foca categorias (ver -Tuning help)
nikto -h https://<alvo> -useproxy http://127.0.0.1:8080   # pelo proxy de evidencia
nikto -h https://<alvo> -o nikto.json -Format json        # salva saida
nikto -h https://<alvo> -maxtime 10m            # teto de tempo
```

Flags extras que valem na mão (todas reais):

```
nikto -Version                                  # confirma presenca/versao no sandbox
nikto -h https://<alvo> -vhost app.interno      # testa um Host: virtual especifico
nikto -h https://<alvo> -id usuario:senha       # autenticacao HTTP basic dentro do escopo
nikto -h https://<alvo> -usecookies             # mantem cookies entre requisicoes
nikto -h https://<alvo> -evasion 1              # tecnica de evasao de IDS (ver -evasion help)
nikto -h https://<alvo> -Pause 2 -timeout 10    # atraso entre req + timeout, para segurar ruido
nikto -h https://<alvo> -C all                  # forca checagem de todos os diretorios CGI
nikto -h https://<alvo> -404code 404 -404string "nao encontrado"  # calibra deteccao de pagina de erro
nikto -list-plugins                             # lista plugins disponiveis
```

Regras de uso:
- Barulhento: confirme a autorização e evite acionar WAF/bloqueio; registre a
  exceção se o alvo travar ou te colocar em lista negra.
- Valide manualmente cada item. O Nikto dá falso-positivo com facilidade,
  principalmente quando o alvo responde 200 para tudo; use `-404code`/`-404string`
  para calibrar a detecção de página de erro antes de confiar na saída.
- Use `-Tuning` para focar categorias (ex.: `9` = SQLi, `b` = Software
  Identification), cortando o que não interessa e reduzindo o ruído.
- `-Pause` e `-timeout` seguram o ritmo em alvo frágil; `-maxtime` evita o scan
  que não acaba.
- Em host com múltiplos vhosts, o `-vhost` muda completamente o que você vê:
  teste cada nome que o recon entregou.

## Evidência a capturar

- A linha do Nikto (OSVDB/ref + URL) que sustenta o achado, mais a resposta HTTP
  real que confirma (via proxy), com timestamp, vinculada ao finding.
- O comando exato e a versão da ferramenta.

## Saída esperada

Lista de itens de baseline (arquivos/misconfigs/headers) já triada (falso-positivo
descartado), cada achado confirmado com a request/response e registrado no grafo,
pronto para orientar o teste direcionado que vem depois.
