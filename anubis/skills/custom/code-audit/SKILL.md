---
name: code-audit
description: "Auditoria de codigo orientada por arquitetura: mapeia superficies de confianca, fluxos sensiveis e classes de bug por componente antes de aprofundar"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Code Audit

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando há acesso ao código-fonte e o objetivo é uma revisão de segurança de verdade,
não só rodar um scanner. Serve para entender como o sistema se organiza e, a partir
desse mapa, concentrar esforço nos pontos onde uma falha custa mais caro.

É o modo para codebase inteiro ou subsistema grande. Se o alvo é só um conjunto de
alterações (PR, commit, branch), use o modo de escopo de diff; se não há fonte e o
alvo é uma instância viva, use um dos modos blackbox. Aqui o diferencial é a leitura
humana guiada pela arquitetura: o scanner acha o padrão óbvio, a auditoria acha a
falha de desenho que nenhum padrão pega.

## Pré-requisitos / escopo
- Codebase in-scope, com permissão de leitura garantida.
- Um ponto de partida para a topologia: arquivo de build, manifesto de dependências,
  diagrama de módulos ou o próprio layout de diretórios.

## Procedimento
A auditoria vai do geral para o específico. Primeiro você desenha o terreno, depois
ataca os trechos que concentram risco. Scanner entra como acelerador da triagem, não
como substituto da leitura: a saída dele prioriza onde olhar, mas o veredito é seu.

1. Levante os componentes e as fronteiras entre eles. Marque onde dado não-confiável
   cruza para dentro de uma zona confiável e onde vivem os ativos sensíveis:
   autenticação, pagamento, PII e segredos. Toda fronteira de confiança (borda HTTP,
   fila/worker, chamada a serviço interno, limite de tenant, troca de privilégio) é
   onde a validação costuma faltar ou pressupor que já ocorreu rio acima.
2. Componente a componente, liste as entradas que o atacante controla e siga cada uma
   até os sinks que ela consegue atingir. Parta do source (handler, parâmetro, header,
   corpo, mensagem de fila) e rastreie o fluxo de dado até o sink perigoso (query,
   `exec`, template, deserializador, caminho de arquivo, chamada de rede), anotando
   cada controle no meio do caminho e se ele de fato neutraliza o dado ou só parece
   neutralizar.
3. Revise com a classe de bug que faz sentido para aquele código em mente: injeção,
   falha de autorização, deserialização, SSRF, path traversal e afins. Deixe a stack
   guiar a hipótese: ORM muda o vetor de SQLi, framework de template muda o de SSTI,
   e cada linguagem tem seu próprio catálogo de sink. Confira os controles tanto pela
   presença quanto pela ordem: autorização checada depois do efeito colateral, ou um
   validador que o caminho de erro ignora, continuam sendo finding.
4. Cruze o resultado com as dependências vulneráveis (ver `dependency-cve-scanning`).
   Uma dependência só pesa como finding quando o código chama de fato o caminho
   vulnerável dela; versão afetada no manifesto é hipótese, não prova.
5. Ordene os candidatos por explorabilidade contra impacto e, quando der, feche com um
   PoC. Candidato que você não consegue nem provar nem descartar não é descartado em
   silêncio: carregue-o como lacuna aberta, com o controle que faltou confirmar
   nomeado, para a próxima rodada ou o teste dinâmico resolver.

## Evidência a capturar
Cada passo precisa de evidência literal vinculada ao finding: requests e responses,
saídas de comando, o PoC. Sem evidência o item não é marcado como provado. Para
finding estático sem runtime, a evidência é o rastro source → controle → sink com
caminho e linha de cada ponto, mais a razão de a cadeia ser alcançável.

## Saída esperada
Um relatório organizado por componente, com os riscos de cada um, os caminhos de fonte
até sink que importam e a lista de findings já priorizada.
