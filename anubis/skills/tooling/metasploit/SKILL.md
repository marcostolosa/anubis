---
name: metasploit
description: Estrutura exata do uso nao-interativo do Metasploit Framework (msfconsole -x, resource scripts, db) para exploracao verificavel em escopo.
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do Metasploit Framework

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando uma hipotese de vulnerabilidade tem modulo correspondente no Metasploit e a
exploracao precisa ser executada de forma controlada e reproduzivel (auxiliary de
scan, exploit com payload definido, post). Prefira o modo nao-interativo dirigido
por script; o console interativo nao serve para automacao de agente.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer modulo.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``). Exploit
  real so em perfil que permita acao intrusiva e com approval quando exigido.

## Procedimento
Docs oficiais:
- https://docs.metasploit.com/
- https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-a-metasploit-module.html
- https://github.com/rapid7/metasploit-framework/wiki

Sintaxe canonica (nao-interativa):
`msfconsole -q -x "<comandos separados por ';'>; exit"`
`msfconsole -q -r <resource.rc>`

Flags de alto sinal:
- `-q` sem banner (saida limpa para parsing)
- `-x "<cmds>"` executa comandos e segue; termine sempre com `; exit`
- `-r <file>` executa um resource script (preferido para fluxos longos)
- `-o <file>` (dentro do modulo via `set`) ou redirecionamento para salvar saida
- `setg RHOSTS <ip>` define alvo global; `set PAYLOAD <payload>`; `set LHOST <ip>`
- `check` valida se o alvo e vulneravel SEM explorar (use antes de `run`)

Baseline seguro para agente em automacao (verificar antes de explorar):
`msfconsole -q -x "use <modulo>; set RHOSTS <alvo>; set RPORT <porta>; check; exit"`

Padroes comuns:
- Scan auxiliary determinista:
  `msfconsole -q -x "use auxiliary/scanner/<cat>/<mod>; set RHOSTS <alvo>; set THREADS 8; run; exit"`
- Exploit com payload explicito e sessao nao-interativa:
  `msfconsole -q -x "use <exploit>; set RHOSTS <alvo>; set PAYLOAD <payload>; set LHOST <ip_sandbox>; set LPORT 4444; check; run -z; exit"`
- Resource script reproduzivel (preferido):
  ```
  # alvo.rc
  use auxiliary/scanner/http/<mod>
  setg RHOSTS <alvo>
  set THREADS 8
  run
  exit
  ```
  `msfconsole -q -r alvo.rc`
- Workspace/db para registrar hosts e servicos:
  `msfconsole -q -x "workspace -a eng_atual; db_status; hosts; services; exit"`

Regras criticas de correcao:
- Rode `check` antes de `run` sempre que o modulo suportar; so prossiga para exploit
  se o alvo estiver in-scope e o perfil de ruido permitir acao intrusiva.
- Defina `PAYLOAD`, `LHOST` e `LPORT` de forma explicita; `LHOST` e o IP do sandbox.
- Nunca use `set PAYLOAD` com shell reverso para um host fora do sandbox/escopo.
- Termine todo `-x` com `; exit` e todo `.rc` com `exit` para nao travar o processo.
- Evite modulos marcados como instaveis/DoS a menos que explicitamente autorizados.

Regras de uso:
- Prefira `-r <resource.rc>` para fluxos com varios passos: fica versionavel e e a
  evidencia do comando exato executado.
- Mantenha `THREADS` moderado (ex.: 8) para uso previsivel de recursos.
- Nao use o console interativo em operacao de agente.

Recuperacao de falha:
- `check` retorna "cannot be determined": confirme RPORT/SSL e a versao do servico
  antes de tentar `run`.
- Payload nao conecta: confira `LHOST` (IP do sandbox alcancavel pelo alvo) e se a
  porta `LPORT` esta livre.
- Modulo ausente: `search <termo>` para achar o path exato antes de `use`.

Em caso de duvida, consulte web_search com:
`site:docs.metasploit.com <modulo ou opcao>`

## Evidência a capturar
- Saida bruta da ferramenta com o comando/resource exato que a gerou,
- Timestamp e versao do Metasploit (`msfconsole --version`),
- Resultado de `check` (vulneravel/nao) e, quando houver exploit, a prova minima de
  impacto (sessao, leitura de arquivo, id), registrada no ``exploitation_graph``.

## Saída esperada
Confirmacao verificavel (ou refutacao) da hipotese de vulnerabilidade, com o PoC
minimo necessario e a evidencia vinculada ao finding.
