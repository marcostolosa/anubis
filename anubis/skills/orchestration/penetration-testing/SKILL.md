---
name: penetration-testing
description: Fluxo-mae de pentest do ANUBIS sobre um alvo autorizado (web, API, repo, URL, dominio ou IP). Encadeia recon, exploracao, pos-exploracao e relatorio, provando cada finding com PoC e evidencia vinculada. Use para pedidos de pentest, hacking autorizado, security scan/audit ou "encontre vulnerabilidades" num alvo dentro do escopo.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Pentest (fluxo-mãe)

> Uso autorizado apenas. Antes de qualquer ação, confirme escopo/RoE válidos
> (anubis.guard). Alvo fora de escopo = pare.

## Quando usar
Quando o pedido é um pentest ou auditoria de segurança sobre um alvo autorizado e
você precisa de um fio condutor de ponta a ponta, não de uma técnica avulsa. Serve
de porta de entrada quando o alvo ainda não é uma única URL ou repositório: aqui
você decide o que testar, em que ordem, e delega cada classe à skill certa.

## Pré-requisitos / escopo
- Escopo carregado e válido: cliente, alvos in-scope, janela e autorização
  assinada.
- Sandbox ativo e proxy de evidência de pé.
- Budget e perfil de ruído definidos (`quiet`/`balanced`/`aggressive`).

## Tipos de alvo aceitos
Um pentest rende mais quando o alvo combina superfícies. Prefira passar mais de uma:

- **Código + app no ar juntos.** Repositório mais a instância em execução dá a
  melhor cobertura: o agente raciocina sobre o controle de acesso lendo a fonte e
  confirma a exploração contra o comportamento vivo. Finding só estático fica como
  hipótese até ser provado em runtime.
- **Spec de API como alvo de primeira classe.** OpenAPI/Swagger e coleção Postman
  entram direto como alvo e viram enumeração completa de endpoints; um `.proto`
  (gRPC) não é alvo, passe-o como arquivo de apoio ao sandbox.
- **Lista de alvos.** Vários hosts/URLs, um por linha, para engajamentos amplos.
- **Credenciais e foco.** Passe contas de teste e áreas de foco por instrução
  (`--instruction`/arquivo). Os bugs de maior impacto quase sempre exigem duas
  contas, idealmente em tenants distintos. Mantenha token fora do histórico de
  shell e de arquivo versionado.

## Procedimento
1. **Recon.** Enumere a superfície dentro do escopo (subdomínios, portas, rotas,
   parâmetros) e grave os assets no grafo. Skills: `api-recon`, `bbot-recon`.
2. **Modelagem (threat_model).** Priorize os alvos por exposição e impacto antes
   de gastar budget com exploração. Havendo repositório, derive o modelo da fonte
   primeiro; em black-box, derive-o do que o recon encontrou e marque o que é
   inferido. Compartilhe um único modelo entre os agentes (ver `root-agent`).
3. **Exploração.** Valide cada hipótese com PoC real e capture a evidência no
   proxy. Skills por classe: `owasp-top-10-testing`, `api-security-testing`, e as
   skills de `vuln/` específicas.
4. **Pós-exploração.** Somente dentro do escopo; documente até onde o acesso
   alcança e registre quem autorizou cada ação sensível.
5. **Relatório.** Consolide os findings com CVSS, classe OWASP e evidência, e
   exporte (SARIF/MD/PDF/SysReptor).

### Modos de varredura
- `quick`: minutos, recorte estreito ou gate de CI por diff.
- `standard`: passada equilibrada para a avaliação principal.
- `deep`: cobertura máxima, horas; use para release ou alvo crítico.

Varreduras longas rodam em segundo plano: dispare e acompanhe pelo cockpit, não
bloqueie indefinidamente.

## Coordenação (raias de ataque)
Ao paralelizar agentes, cada um recebe uma RAIA disjunta - nunca dois na mesma.
Regras obrigatórias (o master aplica ao despachar; o worker aplica ao agir):
- **Uma raia de credencial por serviço.** No máximo UM agente fazendo brute/spray
  contra um mesmo (host, porta, serviço) por vez. Dois brute iguais ao mesmo tempo
  esgotam recurso do operador e podem causar lockout/DoS/degradação do alvo - e não
  ganham velocidade. Proibido.
- **Raias disjuntas no spawn.** Não crie dois agentes cujas raias se sobrepõem (ex.:
  um "brute SSH" e um "brute RDP" que acabam os dois sprayando SSH nos mesmos
  usuários). Defina alvo/porta/serviço de cada agente de forma que não colidam, e um
  agente NÃO migra para a raia de outro (um agente de RDP não faz brute SSH).
- **Reivindicar antes de disparar.** Antes de iniciar brute/spray, o agente ANUNCIA
  a raia no mural do time (host, porta, tipo) e CHECA se já há reivindicação ativa.
  Se houver, coordena (divide o espaço de usuário/senha) em vez de duplicar.
- **Skills obrigatórias por tipo.** Todo agente de exploit/brute/fuzzing nasce com
  `sandbox-ops` (não derrubar o próprio shell ao parar jobs) e `wordlists` (paths
  fixos no sandbox; não procurar nem reextrair rockyou).

## Interpretação do resultado (não falhe aberto)
- Código de saída não-zero = há finding provado no que foi analisado; zero = nada
  explorável foi provado NO QUE FOI ANALISADO, e não que o alvo está limpo.
- Um zero não prova cobertura: se o budget ou o teto de turnos estourou antes do
  fim, a varredura encerra cedo e ainda pode sair com zero. Antes de tratar um
  resultado limpo como cobertura total, confirme que a execução chegou ao fim
  (status concluído, não interrompido) e compare o custo gasto com o budget: se
  bateu no teto, aumente o budget e rode de novo.
- Diga sempre o que NÃO foi testado (ativos sem ambiente de teste, categorias que
  uma passada black-box não alcança, trechos não cobertos por corte de budget).

## Evidência a capturar
Para cada finding: o par requisição/resposta HTTP verbatim, os passos de
reprodução e um PoC executável.

## Saída esperada
A lista de findings verificados (status `verified`/`reproducible`), cada um com
severidade, CVSS, classificação OWASP e evidência vinculada. Export em
SARIF/MD/PDF.
