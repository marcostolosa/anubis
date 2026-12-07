---
name: metasploit
description: "Uso nao-interativo do Metasploit Framework (msfconsole -x, resource scripts e banco de dados) para exploracao verificavel, reproduzivel e dentro do escopo."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do Metasploit Framework

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando uma hipotese de vulnerabilidade tem modulo correspondente no Metasploit e
eu preciso executa-la de forma controlada e reproduzivel: um auxiliary de scan,
um exploit com payload definido, ou um modulo de pos-exploracao. A regra de ouro
aqui e conduzir tudo pelo modo nao-interativo (script ou `-x`): o console
interativo nao serve para automacao de agente porque prende o processo esperando
input e nao deixa rastro do comando exato. Script e, ao mesmo tempo, a execucao e
a evidencia do que foi feito.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer modulo.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
  Exploit real so em perfil que permita acao intrusiva e com approval quando a RoE
  exigir.
- Banco de dados ligado quando eu quiser persistir hosts/servicos/loot: o
  PostgreSQL precisa estar de pe e inicializado (`msfdb init` / `db_status`).

## Procedimento
Docs oficiais:
- https://docs.metasploit.com/
- https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-a-metasploit-module.html
- https://github.com/rapid7/metasploit-framework/wiki

Sintaxe canonica (nao-interativa):
`msfconsole -q -x "<comandos separados por ';'>; exit"`
`msfconsole -q -r <resource.rc>`

Flags de alto sinal:
- `-q` sobe sem banner (saida limpa, melhor para parsing).
- `-x "<cmds>"` executa a sequencia de comandos e continua; termine sempre com
  `; exit` para o processo nao ficar pendurado.
- `-r <file>` executa um resource script; e o modo preferido para fluxos longos,
  porque fica versionavel e reproduzivel.
- `-o <file>` grava a saida do console em arquivo (alternativa ao comando interno
  `spool <file>`, que faz o mesmo de dentro da sessao).
- `-n` sobe sem banco de dados (quando o db nao for necessario e eu quiser menos
  dependencia); `-y <file>` aponta um database.yml alternativo.

Comandos internos que importam:
- `setg RHOSTS <ip>` define o alvo de forma global (vale para todos os modulos da
  sessao); `set RHOSTS <ip>` define so no modulo atual.
- `set PAYLOAD <payload>`, `set LHOST <ip>`, `set LPORT <porta>` configuram o
  payload e o retorno.
- `check` valida se o alvo e vulneravel SEM explorar (rode antes de `run`).
- `run` / `exploit` dispara; `run -z` nao interage com a sessao aberta (fica em
  background), `run -j` roda como job.
- `search <termo>` acha o path exato do modulo; `info` mostra opcoes e alvos;
  `show options` lista o que falta configurar.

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
- Importar resultado de scan externo para o banco:
  `msfconsole -q -x "workspace eng_atual; db_import /evidencia/nmap.xml; hosts; services; exit"`

Regras criticas de correcao:
- Rode `check` antes de `run` sempre que o modulo suportar; so prossiga para o
  exploit se o alvo estiver in-scope e o perfil de ruido permitir acao intrusiva.
- Defina `PAYLOAD`, `LHOST` e `LPORT` de forma explicita; `LHOST` e sempre o IP do
  sandbox, alcancavel pelo alvo (nao o loopback nem um IP interno que o alvo nao
  roteia).
- Nunca aponte um shell reverso para fora do sandbox/escopo: o retorno tem que
  cair na minha infraestrutura controlada, ponto.
- Termine todo `-x` com `; exit` e todo `.rc` com `exit` para o processo nao
  travar esperando input.
- Evite modulos marcados como instaveis ou com rank de DoS a menos que
  explicitamente autorizados: eles podem derrubar o servico e sujar o engajamento.

Regras de uso:
- Prefira `-r <resource.rc>` para fluxos de varios passos: alem de reproduzivel,
  o proprio arquivo e a evidencia do comando exato executado.
- Mantenha `THREADS` moderado (ex.: 8) para uso previsivel de recursos e menos
  chance de estourar conexao no alvo.
- Nao use o console interativo em operacao de agente; se precisar de varios
  passos, coloque no `.rc`.
- Prefira payloads `meterpreter` sobre shell cru quando couber: dao pos-exploracao
  mais limpa e controlada para coletar a prova minima de impacto.

Recuperacao de falha:
- `check` retorna "cannot be determined": confirme `RPORT`/SSL e a versao do
  servico antes de tentar `run`; o modulo pode nao conseguir fingerprintar.
- Payload nao conecta: confira `LHOST` (IP do sandbox alcancavel pelo alvo) e se a
  porta `LPORT` esta livre; verifique tambem se um handler antigo nao ficou preso.
- Modulo ausente: `search <termo>` para achar o path exato antes de `use` (nomes
  mudam entre versoes do Framework).
- Opcao obrigatoria faltando: `show options` lista o que esta vazio; preencha
  antes de `run` em vez de insistir no erro.

Em caso de duvida, consulte web_search com:
`site:docs.metasploit.com <modulo ou opcao>`

## Evidência a capturar
- Saida bruta da ferramenta com o comando ou resource script exato que a gerou,
- Timestamp e versao do Metasploit (`msfconsole --version`),
- Resultado do `check` (vulneravel ou nao) e, quando houver exploit, a prova
  minima de impacto (sessao aberta, leitura de arquivo, `id`/`whoami`), registrada
  no ``exploitation_graph``.

## Saída esperada
Confirmacao verificavel (ou refutacao) da hipotese de vulnerabilidade, com o PoC
minimo necessario e a evidencia vinculada ao finding: nada de "provavelmente
vulneravel", e sim prova ou descarte.
