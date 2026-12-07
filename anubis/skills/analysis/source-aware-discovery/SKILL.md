---
name: source-aware-discovery
description: Disciplina de enumeração na leitura de código - o que manter como candidato separado, por que um irmão seguro não prova nada, e as varreduras por família que quase sempre escapam
license: Apache-2.0
metadata:
  author: anubis
  category: reporting
---

# Descoberta source-aware

> Só opere sob autorização. Nada aqui tem validade fora do escopo e das RoE
> carregados em ``anubis.guard``. Alvo fora de escopo significa parar na hora.

## Quando usar
Durante a leitura de código atrás de bugs, na fase de descoberta: o momento em que você decide o que vira candidato e preserva evidência. Exploração e severidade vêm depois, em outras skills. Aqui o jogo é não perder instância e não entupir candidato.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Ler código atrás de bug falha de dois jeitos opostos. Ou você comprime várias instâncias reais num único candidato e reporta de menos, ou trava no problema mais barulhento do arquivo e nunca varre a família em volta dele. Esta skill é sobre *o que enumerar*; as skills de classe de vulnerabilidade cuidam de *como explorar*.

### Disciplina de instância

**Causa raiz não é candidato.** Um helper perigoso com seis call sites, quatro deles alcançáveis de forma independente, dá quatro candidatos, não uma nota dizendo "o helper é inseguro". Cada um precisa do próprio source, do próprio controle mais próximo e da própria linha, para o leitor conseguir corrigir individualmente.

**Não funda tuplas de prova distintas só porque dividem uma rota.** Execução de comando, SSRF, escrita de path/arquivo, abuso de parser, execução de template e bypass de autorização no mesmo endpoint são findings separados quando o sink, o controle quebrado ou o impacto diferem. Compartilhar URL não é compartilhar bug.

**Mantenha wrapper e helper compartilhado à vista.** Quando o caminho vai de um entrypoint a um sink ou controle compartilhado, registre os dois: o wrapper prova alcançabilidade, o helper é onde o fix entra. Perder qualquer um dos dois torna o finding inacionável, o leitor fica sem saber se chega lá ou onde consertar.

**Um irmão seguro só é controle negativo de si mesmo.** Uma query parametrizada três linhas acima de uma concatenada prova que o dev sabia fazer certo, não que a concatenada é segura. Se algo, isso reforça que a concatenada foi descuido.

**Rotule cada local.** Marque como entrypoint, controle raiz, sink ou implementação concreta. Finding multi-local que não diz qual linha é qual obriga o leitor a refazer toda a sua análise do zero.

### Onde o controle de verdade mora

O erro de descoberta mais comum é grudar no sink dramático e perder o controle quebrado e reutilizável que está logo atrás dele.

- Quando o errado é um resolver, allowlist, denylist, filtro de classe ou guard, *aquela linha* é o candidato. O transporte que chega até ela prova alcançabilidade, não substitui a linha do controle.
- Quando o mesmo filtro ou resolver aparece **duplicado** entre pacotes core, server, client, plugin ou import, cada cópia é candidato por si. Corrigir uma deixa as outras vivas.
- Em subclasse concreta de strategy / handler / converter / operation, leia o helper especializado, não só o override de topo `handle` / `apply` / `perform`. Se a subclasse divide, filtra, canonicaliza ou reconstrói a entrada do atacante antes de delegar a um avaliador compartilhado, a linha da subclasse é o controle raiz.
- Transformações de ramo (append, wildcard, fallback, `from` de copy/move, valor default, resolução de tipo) rotineiramente contornam ou estreitam o validador compartilhado. Guarde o predicado do ramo como local próprio; um finding no helper compartilhado não fecha esses ramos.

### Varreduras por família

Achou uma instância de qualquer item abaixo? Varra a família inteira antes de fechar. Achar uma e parar é o jeito mais fácil de deixar gêmeas da mesma vuln de pé no código.

**Desserialização / construção de objeto.** Enumere cada codec, desserializador, converter e handler de container registrado: array, collection, map, bean, enum, throwable, objeto genérico. Um finding de config de parser no topo não fecha um codec concreto que reinvoca parsing ou resolução de tipo recursivamente sobre dados do atacante.

**XML / parsers.** Enumere factories de parser, readers, converters, validators, transformers e entrypoints de unmarshal, cada um por si. Hardening best-effort não suprime nada: uma flag de secure-processing isolada, um `setFeature` cuja falha é engolida ou logada, ou uma factory default segura deixam abertas as factories fornecidas pelo chamador e os caminhos de converter.

**Modelos de objeto para formatos não confiáveis.** Varra os helpers de primitivo e container que percorrem ou convertem documentos controlados pelo atacante: `to*Array`, `get*`, conversão numérica, `parse*`, iteradores, acessores de tamanho, casts não checados, loops de alocação. A falta de guarda de tipo, tamanho, forma, recursão ou numérico aqui causa confusão de tipo, travessia ilimitada e exaustão de recurso. Essas varreduras geram linhas de candidato, não findings automáticos; promova uma só quando entrada malformada chega ali de forma plausível e a guarda ausente tem efeito de segurança concreto.

**Extração de arquivo e import/restore.** Por operação, mantenha quatro coisas à vista: o nome do membro, o join com o destino, a checagem de contenção e a chamada de extract/write. Um passo de cópia posterior, um gate de manifest ou uma checagem de UUID não fecha nada se a escrita já aconteceu. "A stdlib normaliza paths" não é prova de contenção: o código tem de mostrar contenção por entrada *antes* da escrita, inclusive em symlink, hardlink e cópia recursiva. A escrita nem precisa escapar da raiz da aplicação para importar: sobrescrever config, o diretório de um tenant vizinho ou uma subárvore importada compartilhada já é impacto.

**Operações de filesystem sensíveis a path.** Enumere cada operação exportada por si (restore, import, export, backup, copy, move, download, open, busca de chave/config) e, por operação, mantenha como candidato as linhas de decode, join, normalize, canonicalize, strip-prefix, checagem de extensão e seleção de destino.

**Serviço de arquivo estático e de recurso.** O candidato é a linha que decide se um path escolhido pelo atacante é permitido: a allowlist, o matcher, a canonicalização, o URL decode, a seleção de recurso. Não troque o handler legado vulnerável por um irmão mais seguro e dê o caso por encerrado.

**Requisições de saída.** Para importadores de URL, clientes de webhook e callback, fetchers de preview/render, helpers tipo `downloadFrom` e clientes que seguem redirect: enumere cada destino controlado pelo atacante e o controle de allow/deny/redirect mais próximo. Não descarte a linha porque o fetch é feature prevista, porque o filtro é configurável pelo operador ou vazio por default, ou porque só roda antes da requisição.

**Executores de comando e ação.** Enumere cada tipo de argumento controlável e cada modo de execução antes de dar injeção de comando por coberta. Mapa de type-safety, denylist de tipo inseguro, substituição de template, wrapping de shell, ramo de exec direto e ingestão de argumento por API são cada um um controle separado. Uma denylist que cobre três tipos nada diz sobre os ramos de typecheck no-op que ainda renderizam numa string de shell. Restrição de widget no frontend não é controle nenhum.

**APIs de consulta (SQL, NoSQL, LDAP, XPath e afins).** Não suprima porque o endpoint já é user-facing, porque é insert em vez de leitura, ou porque uma checagem de negócio posterior parece limitar o efeito. Se entrada do atacante chega à sintaxe da consulta ou a operadores de seletor, leve adiante e anote a checagem posterior como contraevidência.

**APIs de patch / edição estruturada.** Em JSON Patch, edição de documento e mutação de config, enumere as operações selecionadas pela requisição: add, remove, replace, move, copy, test. Transformação de path específica de operação, manuseio de append em array e seleção por wildcard seguem como candidato quando alimentam um avaliador ou binder compartilhado.

**Máquinas de estado de autenticação.** O candidato é a linha que instala ou reusa um principal, credencial, token, issuer ou estado de protocolo *depois* de uma transição: pre-auth para autenticado, upgrade de TLS, redirect, consumo de assertion, handoff de IdP. Rebind ou reautenticação ausente nessa costura autentica a identidade errada.

**SSO / SAML / federação.** Mantenha validadores de resposta e de assertion separados de autorizadores genéricos de claims e da autorização de método de serviço: eles quebram de formas diferentes. Inclua as linhas de seleção de assertion, indexação de lista, acesso a DOM, clonagem de nó, busca de objeto assinado, confirmação de subject, recipient, audience, destination, ACS URL e binding de issuer; cada uma decide *qual* assertion é confiável. A falha de assinatura clássica: um loop de validação ou uma flag `foundValid`, seguida por um caminho **separado** de índice fixo, primeiro elemento, clone, re-serialização ou return. Trate essa linha de seleção posterior como o controle quebrado até provar que o objeto validado e o objeto consumido são byte a byte idênticos e igualmente vinculados. Esse é o descasamento validado-vs-consumido, invisível se você só lê o validador.

**Realms e authenticators.** Enumere as implementações concretas (LDAP, Kerberos, PAM, SAML, OAuth/OIDC, realms custom) antes de promover um finding genérico de auth HTTP. Em bind multi-etapa ou com upgrade de TLS, mantenha à vista a linha de bind/rebind e a de instalação de credencial.

**Rotas de autoatualização.** Inclua o guard que compara o objeto requisitado com o persistido. Checagem ausente em escalar sensível à segurança e em alias de coleção deixa o usuário mudar a própria identidade, papéis, grupo, tenancy ou propriedades de recuperação de conta.

**Código utilitário de protocolo.** Em repositórios pesados em protocolo, leia os helpers de versão, capacidade, feature e negociação mesmo quando os candidatos óbvios são rotas REST e de admin. Procure `Version`, `versionCompare`, `Capability`, `Feature`, `Negotiation` e os métodos de comparação em volta: bug de downgrade e de confusão mora ali, e ninguém costuma olhar.

**Endpoints públicos de webhook / status / callback.** Enumere estes separados dos bugs de credencial vizinhos sempre que leiam objeto protegido, disparem job ou mudem estado protegido.

### Entradas que cruzam fronteira

Em frameworks e bibliotecas, valores vindos de cliente, tenant, aplicação, IdP, exceção e configuração importada são controlados pelo atacante quando depois são renderizados, avaliados, parseados ou usados para autorização, desde que exista um caminho de runtime plausível a partir de alguma fronteira. Não suprima só porque o escritor do valor vive fora deste repositório; só suprima com evidência de que o valor é trusted-only em deploys normais, nunca por suposição.

Do mesmo modo, não suprima um candidato de alto impacto porque a API está deprecada, é opt-in ou vem documentada como perigosa. Anote isso como precondição e mantenha o candidato: código entregue com controle contornável é código entregue, e o aviso na doc não desarma o sink.

### A régua do finding

Vale abrir candidato: bypass de autorização, confused deputy, SSRF, path traversal, injeção com sink real, exposição cross-tenant, mudança de estado sensível sem imposição de controle, escape de sandbox ou de fronteira de confiança.

Não vale: "isto poderia ter mais validação" sem caminho, queixa de estilo e manutenibilidade, e variante cosmética de um candidato já aberto.

{% if coverage_tools %}
Siga lendo até não restar candidato plausível distinto, então registre o que varreu com `record_coverage`, inclusive as famílias que voltaram limpas.
{% else %}
Siga lendo até não restar candidato plausível distinto.
{% endif %}

## Evidência a capturar
- Cálculo do score com a justificativa de cada métrica,
- Evidência vinculada de cada finding citado,
- Trilha de decisão (o que foi descartado e por quê).

## Saída esperada
Relatório consolidado com findings deduplicados, score calibrado e export SARIF/MD/JSON/CSV/PDF.
