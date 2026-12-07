---
name: patch-diff
description: "N-day sem PoC publica: quando uma CVE conhecida afeta o alvo mas nao ha exploit/PoC publico utilizavel, localiza o commit/patch de correcao, compara a versao vulneravel com a corrigida, isola a mudanca de seguranca e deriva uma PoC propria a partir da condicao que o patch fechou."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Patch Diff (derivar PoC do patch - n-day)

> So com autorizacao. Fora do escopo/RoE carregado em ``anubis.guard`` nada
> aqui se aplica. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Quando ha uma CVE/versao vulneravel conhecida no alvo autorizado e NAO existe PoC ou
exploit publico utilizavel (ou o que existe nao serve pro seu caso). Em vez de chutar o
gatilho, use a propria correcao do fornecedor como mapa: o que o patch passou a bloquear
denuncia a condicao exata do ataque. O gatilho tipico do researcher e esse: `cvemap`/
busca aponta a CVE, mas a procura por PoC publica (exploit-db, GitHub, advisories) volta
vazia.

## Pré-requisitos / escopo
- Alvo e versao in-scope; fingerprint confiavel do produto e versao (whatweb/httpx,
  banner, pacote). Sem saber a versao exata, voce nao tem como afirmar que o alvo esta
  antes do patch.
- Referencias da CVE: advisory (NVD, GHSA, aviso do fornecedor) e, de preferencia, o
  link do commit/PR de correcao e a versao "Fixed in".
- Acesso ao codigo das duas versoes (tags/releases do repo, tarball) ou aos binarios
  das duas versoes. Sem fonte, faca por binario (ver `reverse-engineering`).
- `allow_web_research` habilitado para buscar advisory/commit quando preciso.

## Procedimento
A correcao e o mapa: trabalhe de tras para frente, da mudanca ate a condicao que a
motivou. O fornecedor ja fez o trabalho de identificar o ponto fragil ao corrigi-lo;
voce so precisa ler o que ele mexeu.

0. **Localize a correcao (sem PoC publica).** A partir da CVE, ache a versao "Fixed in"
   e o COMMIT/PR de correcao: siga os links em References do advisory (NVD/GHSA), o
   CHANGELOG/release notes e o repositorio do projeto. Baixe o codigo da versao
   VULNERAVEL e da CORRIGIDA (ex.: `git clone` + `git diff v_vuln v_fix`, ou o patch do
   commit direto do repo). Se for binario/pacote, pegue as duas versoes para
   diff/decompilacao.
1. **Diff.** Gere o diff fonte-a-fonte (ou binario-a-binario) das duas versoes e filtre
   o ruido para destacar a mudanca com cara de seguranca: validacao nova, sanitizacao,
   limite, troca de API insegura, checagem de auth/limite adicionada. Refactor e bump de
   versao sao ruido; o que interessa e a linha que passou a barrar alguma coisa.
2. **Isole.** Ache a funcao/trecho corrigido e entenda o que a correcao passou a EXIGIR
   ou VALIDAR que antes nao validava. Essa delta e a vulnerabilidade escrita em
   negativo.
3. **Derive a pre-condicao.** A vulnerabilidade e a entrada ou o estado que o patch
   agora bloqueia e que antes passava. Reconstrua o caminho do input ate esse ponto
   (parametro, rota, header, campo) no alvo ainda sem patch.
4. **Construa a PoC.** Monte um PoC controlado que satisfaz a pre-condicao e dispara a
   condicao fechada pelo patch, no alvo autorizado. Comece minimo (so provar o gatilho)
   e so entao escale para impacto. Capture a evidencia pelo proxy do inicio ao fim.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: o commit/patch de
referencia (hash e URL), o diff relevante, os requests/responses do PoC e a saida que
prova o gatilho. Sem PoC que dispara a condicao, o item fica como hipotese, nao como
provado.

## Saída esperada
A descricao da vulnerabilidade a partir do que o patch fechou, a condicao que a dispara e
um PoC proprio funcional no alvo autorizado (ou a conclusao fundamentada de que a versao
do alvo nao e exploravel pela condicao analisada).
