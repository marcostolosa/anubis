---
name: amass
description: "Enumeracao profunda de subdominios e mapeamento de superficie com o OWASP Amass: coleta passiva de dezenas de fontes, resolucao ativa e brute DNS opcional, mais intel de ASN/dominio para enxergar o perimetro externo relacionado ao alvo."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Amass

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo nao esta no escopo, pare antes de rodar qualquer coisa.

## Quando usar
Quando o objetivo e exaurir os subdominios de um alvo, indo mais fundo do que o
subfinder consegue sozinho, e tambem descobrir dominios e faixas de ASN associados
a organizacao. A regra de ouro: comece sempre pela coleta passiva; so avance para
os modos que resolvem/brutam DNS com autorizacao explicita, porque esses geram
trafego mensuravel e deixam rastro.

E a ferramenta certa quando subfinder deixou a sensacao de "faltou alguma coisa",
ou quando o engajamento permite expandir o escopo por organizacao (varios dominios,
blocos de IP) e nao so por um dominio unico.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); mantenha os
  dominios in-scope. Cuidado redobrado com `amass intel`: expandir por ASN pode trazer
  ativos que nao estao no RoE, e so listar ja nao autoriza testar.
- `amass` instalado no sandbox. Confirme a presenca e a versao com `amass -version`,
  porque a sintaxe de subcomandos mudou entre linhas de versao (o Amass v4 reorganizou
  bastante coisa); na duvida sobre uma flag, consulte `amass enum -h` na build local.
- Para render melhor na coleta passiva, configure as API keys no arquivo de
  configuracao do Amass (datasources). Sem elas o passivo ja funciona, mas com elas
  o alcance aumenta bastante.

## Procedimento
```
amass enum -passive -d <dominio> -o subs.txt        # so fontes passivas (OSINT)
amass enum -active -d <dominio> -o subs.txt          # resolve/valida (toca em DNS)
amass enum -brute -d <dominio> -w <wordlist> -o subs.txt   # brute DNS (barulhento, autorizar)
amass intel -d <dominio>                              # dominios/ASN relacionados (cuidado com escopo)
amass intel -asn <ASN>                                # faixas de um ASN
```
Entendendo cada modo:
- `amass enum -passive`: consulta apenas fontes de terceiros (OSINT, CT logs, bases
  passivas) e nao resolve nada contra o DNS do alvo. E o ponto de partida seguro e
  silencioso; o resultado e amplo mas pode conter entradas que ja nao resolvem.
- `amass enum -active`: alem do passivo, resolve e valida os nomes, e pode puxar
  certificados por conexao direta. Isso gera consultas DNS e handshakes contra a
  infra do alvo, portanto exige autorizacao.
- `amass enum -brute -w <wordlist>`: tenta adivinhar subdominios por forca bruta
  usando a wordlist (`-w`). E o modo mais barulhento de todos; use wordlist adequada
  ao alvo e so com autorizacao clara, porque dispara um volume alto de queries DNS.
- `amass intel -d <dominio>`: trabalha no nivel da organizacao, tentando descobrir
  outros dominios e os ASNs ligados a ela. Util para expandir o perimetro, perigoso
  para o escopo.
- `amass intel -asn <ASN>`: lista as faixas de rede (CIDRs) de um ASN, o que ajuda a
  enxergar blocos de IP da organizacao.

Flags de apoio que valem lembrar (confirme na sua versao com `-h`):
- `-o <arquivo>`: grava a saida; use sempre para ter fonte reaproveitavel.
- `-df <arquivo>`: le varios dominios-alvo de um arquivo em vez de um unico `-d`.
- `-config <arquivo>`: aponta o arquivo de configuracao com as API keys das datasources.
- `-timeout <min>`: encerra a enumeracao depois de N minutos, bom para caber no budget.

Regras de uso:
- Comece por `-passive`; so parta para `-active`/`-brute` com autorizacao, porque
  ambos geram trafego DNS atribuivel ao teste.
- `amass intel` pode revelar ativos FORA do escopo. Descobrir nao e permissao: nao
  teste o que o RoE nao cobre, por mais tentador que pareca.
- Deduplique a saida com `anew` e cruze com `subfinder` para ampliar cobertura; depois
  passe por `dnsx` (resolucao) e `httpx` (quais estao vivos e com que tecnologia).

Gotchas:
- O modo passivo pode demorar e devolver muitos subdominios mortos; a limpeza real
  vem ao passar por `dnsx`/`httpx`, entao nao trate a lista bruta como "ativos vivos".
- Brute DNS contra alvo com wildcard DNS gera um mar de falsos positivos (tudo
  resolve). Detecte wildcard antes e trate os resultados com ceticismo.
- Em bug bounty, expandir por ASN com `intel` facilmente estoura o escopo do programa;
  confirme no RoE quais dominios e faixas estao realmente autorizados.

## Evidência a capturar
- A lista de subdominios e dominios encontrados, com a fonte e o modo usado (passivo,
  ativo, brute) e o timestamp. Para tudo que for efetivamente testado, registre o
  asset resolvido (IP/host) vinculado ao grafo, para dar rastreabilidade ao finding.

## Saída esperada
Uma lista ampla e deduplicada de subdominios in-scope e, quando autorizado, de
dominios e faixas de ASN relacionados, pronta para a etapa de resolucao, probing
(httpx) e teste direcionado. O que entra no grafo e a superficie validada, nao o
amontoado bruto de nomes.
