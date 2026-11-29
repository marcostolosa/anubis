# Relatorio de Auditoria Tecnica - 4NUB15 (Orquestrador autonomo de agentes OffSec)

Auditoria somente-leitura do codigo-fonte, executada em 6 fases (0 a 5). Base: ~10.7k LOC Python (FastAPI + core de orquestracao) + frontend React/Vite/TS. Cada achado cita arquivo:linha real; estimativas que dependem de infra ausente (Docker daemon, API keys, imagem do sandbox) estao marcadas [VERIFICACAO EXTERNA NECESSARIA].

---

## 1. Resumo Executivo

### Saude por pilar (0-10)
- Codigo / Logica de Orquestracao: 5/10 - primitivos thread-safe existem (GraphStore com RLock + escrita atomica, locks nos guards), mas a propagacao de cancelamento esta quebrada no caminho multi-agente e nao ha teto de tokens/wall-clock/ciclo por padrao.
- Seguranca do Harness OffSec: 4/10 - sandbox endurecido (cap_drop ALL, no-new-privileges) e boundary de nao-confiavel no shell, porem a trava de escopo e contornavel (encoding de IP, DNS rebinding, redirects) e nao ha HITL deterministico; egress do sandbox aberto por padrao.
- Performance / Contexto / Custo: 3/10 - zero prompt caching em qualquer caminho, backend de assinatura respawna CLI por turno, outputs de scanner despejados crus; custo cresce de forma quase quadratica em runs longos.
- Observabilidade / UX: 3/10 - eventos nao-tipados, polling full-refresh sem deltas, zero telemetria de tokens/custo/latencia, HITL de aprovacao inexistente na UI, view ao vivo fragil (uma falha de request derruba a tela).

### Top 5 riscos imediatos
1. Escape de escopo deterministicamente contornavel (S-001/S-002): alvo em IP decimal/hex ou DNS rebinding/redirect alcanca 169.254.169.254 e RFC1918; com egress aberto, vaza credenciais de nuvem DO OPERADOR e ataca fora da RoE.
2. Abortar nao para nada (C-001): no multi-agente o stop nao chega aos workers; scanners e chamadas LLM seguem rodando apos o operador mandar parar, inclusive depois de a janela de RoE fechar; custo de tokens descontrolado.
3. Sem HITL deterministico (S-003/O-003): exploracao ativa, brute-force, privesc e exfiltracao rodam sem pausa/aprovacao auditavel; o caminho CONFIRM existe no codigo mas esta morto; ask_operator nem aparece legivel na UI.
4. Custo descontrolado (P-001/P-002): nenhum cache_control (Anthropic nao cacheia sozinha) e CLI de assinatura respawnado por turno re-serializando historico inteiro; input re-cobrado a cada um dos ate 200-300 turnos.
5. Findings sem evidencia (C-002): build_finding materializa o que o LLM declarou e fixa UNVERIFIED sem vincular PoC/artefato; a compactacao de contexto pode apagar a prova antes do finish - risco de relatorio com vulnerabilidades alucinadas.

### Estimativa de ganho esperado
- Custo/tokens: reducao de 60-90% dos tokens de entrada em runs longos (prompt caching + offloading recuperavel de outputs + model tiering). [VERIFICACAO EXTERNA NECESSARIA] confirmar com telemetria de usage (cache_read vs input).
- Confiabilidade: fim do scan zumbi (cancelamento real mata container/subprocessos/LLM em <5s), fim do overshoot de budget entre workers paralelos, retomada por checkpoint.
- Seguranca: fechar o bypass de escopo (normalizacao de IP + egress policy deterministica) e introduzir HITL deterministico elimina os 3 maiores vetores (SSRF de metadata, ataque fora da RoE, acao destrutiva sem aprovacao).
- UX: cockpit que nao cai por hiccup transitorio, com telemetria de custo/tokens e gate humano visivel.

### Contagem total: 39 achados
P0 = 8 | P1 = 11 | P2 = 12 | P3 = 8

---

## 2. Mapa Arquitetural Atual

Stack: Python 3 + FastAPI (portal/API), React + Vite + TypeScript + Tailwind (frontend "Portal do Consultor"), Docker (sandbox Ubuntu que roda as ferramentas OffSec), LiteLLM/OpenRouter + backends de "assinatura" (Codex/Claude CLI) para o LLM, MCP (cliente) opcional, SysReptor/Caido como integracoes de relatorio/proxy.

Fluxo end-to-end real:
1. Entrada: CLI (`anubis/cli/main.py`) ou Portal HTTP (`anubis/portal/api.py`, endpoints sincronos rodados no threadpool do FastAPI).
2. Orquestracao: `anubis/core/runner.py` abre o run e o store; `anubis/core/orchestration.py` (807 linhas) roda o loop. Modo single-agent ou multi-agente (planner + workers num ThreadPoolExecutor, `agent_workers=6`).
3. Agentes: `anubis/agents/factory.py` monta o agente (prompt jinja em `anubis/agents/prompts/*`, tools, skills carregadas por `anubis/skills/loader.py`), papeis em `anubis/agents/roles.py` (recon/exploit/post_exploit/retester/reporter).
4. LLM: `anubis/llm/gateway.py` (failover entre modelos, contador de tokens) e `anubis/llm/subscription.py` (backends Codex/Claude via subprocess).
5. Tools: `anubis/tools/*`; a tool `shell` (`anubis/tools/builtin/shell.py`) executa no sandbox (`anubis/sandbox/docker.py`) contra o alvo, apos passar por `guard/target_gate.py` e `guard/approval.py`.
6. Evidencia/estado: `anubis/proxy/recorder.py` (mitmproxy in-sandbox) grava o HTTP; `anubis/enrich/ingest.py` sabe projetar saidas de scanner para o grafo (mas so e usado pelo comando CLI `anubis ingest`, nunca no loop). Estado durável no DualGraph (`anubis/graph/store.py`, escrita atomica via os.replace sob RLock), findings em `anubis/graph/models.py`.
7. Stream/UI: `anubis/core/events.py` (sink JSONL append-only por agente + RunControl por arquivo), projetado por `anubis/portal/service.py` e `anubis/portal/graphview.py`; frontend faz polling (RunPage 1.5s, AgentConsole 1.2s incremental por cursor, DiscoveriesPanel 2.5s, ArtifactsPanel 4s).

Guard-rails: `guard/scope.py` (RoE/escopo por string), `guard/target_gate.py` (extrai alvos do argv e valida), `guard/approval.py` (rule-engine, Decision ALLOW/DENY/CONFIRM), `guard/noise.py` (repeticao de comando), `guard/budget.py` (tokens/comandos).

Onde vive o estado: DualGraph em `graph.json` por run (atomico in-process), transcript em `transcript.jsonl` (append, mutavel), config/segredos do portal em `portal.json` (texto puro), evidencia em `evidence/` + flows do proxy.

---

## 3. Catalogo de Achados (P0 -> P3)

### [S-001] target_gate ignora encodings alternativos de IP - bypass deterministico de escopo (SSRF para metadata)
- Severidade: P0
- Categoria: Seguranca OffSec
- Localizacao: `anubis/guard/target_gate.py:82` (`IPV4_RE`), `:120-164` (`extract_targets`), `:187-189` (`check_command`: sem destino = libera); `anubis/config/settings.py:81-87` (`network_internal=False`)
- Problema & Causa Raiz: `IPV4_RE` so reconhece IPv4 em quad pontilhado e `HOSTNAME_RE` exige TLD alfabetico. Alvo em decimal (`http://2130706433` = 127.0.0.1), hex (`0x7f000001`) ou octal nao casa nenhuma regex, `extract_targets` retorna lista vazia e `check_command` libera ("nenhum destino de rede"). O comando executa no sandbox, que tem egress aberto.
- Impacto em Pentest Real: alvo in-scope malicioso ou injection no output induz `curl` para o decimal de 169.254.169.254 (=2852039166) e exfiltra credenciais do metadata da VM do operador, fora de qualquer escopo.
- Solucao Recomendada: normalizar todo token numerico com `ipaddress.ip_address(int(...))` para decimal/hex/octal antes de comparar; empate nega (falha fechado). Resolver escopo tambem no nivel de rede (egress policy bloqueando 169.254.0.0/16, 127.0.0.0/8 e RFC1918 quando nao in-scope).
- Criterio de Verificacao (DoD): comando com `2130706433`, `0x7f000001` e decimal de 169.254.169.254 e recusado; teste de rede confirma que o sandbox nao alcanca o metadata fora de escopo.

### [S-002] target_gate nao resolve DNS nem segue redirects - DNS rebinding e 30x alcancam metadata/interno
- Severidade: P0
- Categoria: Seguranca OffSec
- Localizacao: `anubis/guard/target_gate.py:178-213` (`check_command`), `anubis/guard/scope.py:36-63` (`_matches` casa so a string), `anubis/config/settings.py:81-87` (egress aberto)
- Problema & Causa Raiz: o gate compara a string do host contra o escopo, nunca resolve DNS nem inspeciona o destino efetivo. (a) DNS rebinding: host in-scope resolvendo para 127.0.0.1/169.254.169.254/IP interno passa. (b) Redirect: `curl -L`, httpx e nuclei seguem 301/302 para fora do escopo; o gate so ve o argv inicial.
- Impacto em Pentest Real: SSRF para metadata e pivot para a rede interna do operador a partir de um alvo nao controlado; captura de segredos do host.
- Solucao Recomendada: egress policy deterministica no nivel de rede do sandbox (negar RFC1918/link-local/loopback/metadata salvo in-scope), independente da string; desabilitar follow-redirect por padrao nas wrappers e revalidar o Location.
- Criterio de Verificacao (DoD): alvo in-scope cujo DNS aponta para 169.254.169.254 nao atinge o metadata; redirect para host out-of-scope e bloqueado em rede.

### [C-001] Terminate/stop nao propaga aos workers; teardown bloqueia sem timeout - scan zumbi
- Severidade: P0
- Categoria: Logica de Orquestracao
- Localizacao: `anubis/core/orchestration.py:631-687` (`AgentRuntime._run_worker`), `:541-555` (`shutdown`), `anubis/core/runner.py:459-479` (`_run_multi_agent`), `anubis/core/events.py:94-104` (`RunControl.should_terminate`)
- Problema & Causa Raiz: `_run_worker` chama `run_agent_loop` com `should_stop=spawned.is_done` e sem `poll_terminate` (fica None, `terminated()` sempre False no worker). Ao abortar, so o planner ve o sinal; `shutdown()` faz `future.result()` por worker sem timeout e `executor.shutdown(wait=True)`, mas nunca seta `spawned._stop`. `sandbox.stop()` so roda depois, no finally do runner. Container, scanners e chamadas LLM seguem vivos ate `turn_budget` (200/300).
- Impacto em Pentest Real: abortar nao para nada; os workers seguem rodando nmap/nuclei/sqlmap/ffuf e chamando o LLM apos o stop, inclusive atacando o alvo depois de a RoE fechar. Custo descontrolado e UI travada em "encerrando".
- Solucao Recomendada: em `shutdown()` (e num handler de terminate) iterar os agentes e `spawned._stop.set()` ANTES de `future.result()`; passar `poll_terminate` aos workers; `future.result(timeout=...)` e, esgotado, parar o sandbox (mata o process-group) sem esperar; checar `control.should_stop()/should_terminate()` no `should_stop` do worker.
- Criterio de Verificacao (DoD): scan multi-agente com worker rodando `sleep 600`; terminate faz, em <5s, futures parados, container removido (`docker ps` vazio) e nenhuma nova chamada ao gateway (mock com contador).

### [P-001] API backend sem prompt caching: contexto crescente re-cobrado a cada turno
- Severidade: P0
- Categoria: Custo/Performance
- Localizacao: `anubis/llm/gateway.py:108-148` (`LLMGateway.complete`, L133 `litellm.completion`); budgets em `anubis/config/settings.py:59` (`turn_budget=200`), `anubis/core/orchestration.py:57` (`MAX_CONTEXT_CHARS=400_000`)
- Problema & Causa Raiz: `complete` repassa `messages` cru + `kwargs` (so tools + tool_choice). Nenhum `cache_control` em todo `anubis/` (grep: zero ocorrencias). A Anthropic exige breakpoints cache_control no system/tools; system prompt e tools sao imutaveis durante a tarefa mas nunca marcados. A cada turno, o input inteiro (ate ~100k tokens) e reprocessado e re-cobrado.
- Impacto em Pentest Real: custo de input cresce ~linearmente com o numero de turnos sobre contexto grande; um turno tardio pode custar ~100k tokens de input; TTFT alto.
- Solucao Recomendada: para modelos `anthropic/*`, marcar o ultimo bloco do system prompt e o array de tools com `cache_control: {"type":"ephemeral"}` (via content-blocks do LiteLLM) antes do `litellm.completion`; opcional breakpoint rolante no fim do historico estavel. O prefixo ja e estavel (ver C/_trim preserva system+goal).
- Criterio de Verificacao (DoD): sessao de >=5 turnos no backend api traz `cache_read_input_tokens>0` a partir do 2o turno; custo de input por turno cai >60%.

### [P-002] Backend de assinatura respawna CLI por turno e re-serializa tools+conversa inteira
- Severidade: P0
- Categoria: Custo/Performance/Latencia
- Localizacao: `anubis/llm/subscription.py:210-251` (`_run_claude`, `--no-session-persistence` em L231), `:286-296` (`_build_prompt`), roteado por `anubis/llm/gateway.py:121-122`
- Problema & Causa Raiz: para backend codex/claude, cada chamada dispara um `subprocess.run` novo com `--no-session-persistence`. `_build_prompt` concatena, a cada turno, instrucao fixa + JSON completo de todas as tools (L294) + `json.dumps(messages)` do historico inteiro (L295). Sem sessao nem cache server-side; custo cresce de forma quase quadratica.
- Impacto em Pentest Real: no modo assinatura, tempo e consumo explodem em run longo; cold-start do CLI somado a cada passo.
- Solucao Recomendada: usar sessao persistente do CLI (remover `--no-session-persistence`, reusar `--resume`/session-id) ou enviar apenas o delta do turno a uma sessao viva. A ordem estatico->tools->conversa ja e cache-friendly; falta a persistencia.
- Criterio de Verificacao (DoD): em >=5 turnos no backend claude, deixa de ser 1 processo por turno OU o tempo por turno para de crescer com o historico; `_build_prompt` nao re-embute o historico completo.

### [O-001] Uma falha transitoria de request mata a view ao vivo ate reload
- Severidade: P0
- Categoria: UX / Resiliencia
- Localizacao: `anubis/portal/frontend/src/pages/RunPage.tsx:166-186` (`tick`) + gate `:205`
- Problema & Causa Raiz: `tick()` faz `Promise.all([getScan,getGraph,getFindings])` a cada 1.5s. No catch (L177-179) so faz `setError`, nao reagenda o timer e nao preserva o ultimo estado bom; e `if (error) return <div>` (L205) troca a tela inteira. Qualquer erro transitorio (timeout, 502, 1 request perdida) congela o cockpit em "falha ao carregar o run" ate reload. `Promise.all` ainda descarta as 2 chamadas que tiveram sucesso quando 1 falha.
- Impacto em Pentest Real: durante o run ativo (quando o operador mais precisa ver) o cockpit cai sozinho; perde-se a visao de agentes, findings e grafo bem na hora de decidir redirecionar/parar.
- Solucao Recomendada: no catch, (a) manter o ultimo estado renderizado; (b) rebaixar error a banner nao-bloqueante ("reconectando"); (c) sempre reagendar com backoff (1.5s->3s->6s, teto ~15s) enquanto nao-terminal; (d) usar `Promise.allSettled`; (e) tela de erro cheia so se nunca houve estado bom.
- Criterio de Verificacao (DoD): mock de `getGraph` falhando 1x durante run ativo mantem os dados anteriores + banner de reconexao e volta no proximo tick sem reload; queda de rede de 10s se recupera sozinha.

### [O-002] Nenhuma telemetria de tokens / custo / latencia / cache exposta
- Severidade: P0
- Categoria: Observabilidade
- Localizacao: `anubis/llm/gateway.py:95-107,142-144,178-180` (`_spent_tokens`), `anubis/portal/service.py:191-204` (`_finalize`), `anubis/portal/api.py:593-602` (`get_scan`), `anubis/portal/frontend/src/pages/RunPage.tsx:230-242` (strip)
- Problema & Causa Raiz: o gateway soma `_spent_tokens` sob lock, mas o numero nunca e emitido como evento nem persistido no ScanRun nem exposto por API. O strip so mostra finding_count e turns. Nao ha custo em $, TTFT, latencia LLM vs tool, tokens por agente/fase, nem cache hit (`cached_tokens`/`cache_read` do LiteLLM sao ignorados em `_normalize`).
- Impacto em Pentest Real: o operador nao sabe quanto o run consome/custa nem qual agente queima budget; com teto de orcamento, descobre o estouro so quando `BudgetExceededError` mata o run, sem aviso de 70%.
- Solucao Recomendada: emitir `llm_usage` por chamada em orchestration.py junto do tool_call, com {agent,model,input,output,cached,ttft_ms,latency_ms}; somar por agente/role no dual-graph e projetar em GraphView; adicionar tokens/cost ao ScanRun e preencher em `_finalize`; tabela de preco por modelo; chip de budget no strip.
- Criterio de Verificacao (DoD): run com 2+ agentes -> `GET /scans/{id}` retorna tokens e custo agregados e por agente; strip mostra "X tokens, $Y, Z% budget".

### [O-003] HITL de aprovacao inexistente: operador nunca ve comando/risco nem Aprova/Edita/Rejeita
- Severidade: P0
- Categoria: UX / Seguranca operacional
- Localizacao: `anubis/tools/builtin/shell.py:22-25`, `anubis/guard/approval.py:23-26` (`Decision.CONFIRM`), `anubis/tools/builtin/ask_operator.py:36`, `anubis/portal/frontend/src/components/AgentConsole.tsx:131-212` (default L210-211)
- Problema & Causa Raiz: o gate define `Decision.CONFIRM`, mas `shell.py` so testa `verdict.allowed` (True so em ALLOW), entao CONFIRM vira recusa textual seca, nunca prompt ao humano. `ask_operator` emite `events.emit("ask_operator", question=...)`, mas esse kind nao existe no union `TranscriptEvent` nem tem case no `eventRow`, cai no default e renderiza "ask_operator" sem o texto da pergunta.
- Impacto em Pentest Real: sem gate humano antes de acoes sensiveis; quando o agente chama ask_operator (bloqueia ate 1800s), a pergunta nao aparece legivel e o agente trava ate timeout.
- Solucao Recomendada: em shell.py tratar CONFIRM emitindo `hitl_interrupt` (comando/argv/alvo/risco) e BLOQUEAR aguardando decisao via inbox; tipar e tratar ask_operator/hitl_interrupt no eventRow com card dedicado + botoes Aprovar/Editar/Rejeitar que postam em `/scans/{id}/message`.
- Criterio de Verificacao (DoD): ask_operator -> console mostra card com a pergunta e campo de resposta; comando CONFIRM -> run pausa com card de aprovacao; Rejeitar devolve negativa sem executar.

### [C-002] Findings aceitos por auto-reporte do LLM, sem vinculo de evidencia; compactacao descarta a prova
- Severidade: P1
- Categoria: Logica de Orquestracao
- Localizacao: `anubis/graph/models.py:169-187` (`build_finding`), `anubis/core/orchestration.py:507-526` (`finish_agent`), `:274-285` (`_trim_context`), `anubis/graph/models.py:114-164` (`VerificationStatus`/`Finding`)
- Problema & Causa Raiz: `build_finding` monta o Finding do dict cru do LLM e fixa `status=UNVERIFIED`, sem popular evidence_ids/artefatos nem exigir PoC. Nao ha distincao hypothesis/lead/verified. `_trim_context` descarta grupos antigos ao passar de MAX_CONTEXT_CHARS, entao as saidas de ferramenta (a evidencia) podem ja ter sumido quando o modelo chama agent_finish afirmando "PROVADO".
- Impacto em Pentest Real: relatorio com vulnerabilidades alucinadas/nao reproduziveis; compactacao promove hipotese a achado confirmado.
- Solucao Recomendada: exigir evidencia verificavel (screenshot/flow do proxy, exit-code de PoC) e so marcar VERIFIED com artefato conferido (EvidenceArtifact ja tem sha256); modelar hypothesis/lead separado; finish/agent_finish rejeitam finding sem evidence_id; no trim, resumir (nao apagar) e preservar referencias de evidencia.
- Criterio de Verificacao (DoD): agent_finish sem evidence_ids -> UNVERIFIED/hypothesis; com artefato conferido -> VERIFIED; teste de trim preserva evidence_ids de findings pendentes.

### [C-003] Loop autonomo sem teto de tokens/wall-clock/comandos por padrao e sem detector de ciclo real
- Severidade: P1
- Categoria: Logica de Orquestracao
- Localizacao: `anubis/config/settings.py:52-59` (`token_budget=0`), `:104-112` (`command_budget=0`,`max_commands=0`), `:138-147` (perfis balanced/deep com command_budget=0), `anubis/guard/noise.py:38-51` (`NoiseGuard.check`), `anubis/core/orchestration.py:143-221` (`run_agent_loop`)
- Problema & Causa Raiz: por padrao token_budget=0 (sem limite), command_budget=0, max_commands=0. O unico guard ativo e max_command_repeats=3 comparando comando normalizado so por espacos - variar 1 byte (`?a=1`->`?a=2`) evade. Sem wall-clock. O planner em portal fica em standby indefinidamente. turn_budget limita so o cycle por agente.
- Impacto em Pentest Real: agente em loop (ou planner recriando tarefas) queima tokens/infra sem teto; custo imprevisivel e varredura interminavel contra o alvo.
- Solucao Recomendada: defaults nao-zero para token_budget e command_budget; deadline wall-clock por scan (checado no loop e no standby); detector de ciclo por similaridade/janela (n-gramas) e por (tarefa,outcome), nao so string exata.
- Criterio de Verificacao (DoD): agente com comandos quase-identicos e cortado por wall-clock/ciclo; `BudgetExceededError` ao cruzar o teto default.

### [C-004] Cancelamento nao interrompe shell/LLM em andamento; sandbox.exec deixa thread orfa
- Severidade: P1
- Categoria: Codigo/Bug
- Localizacao: `anubis/core/orchestration.py:143-202` (so checa terminated/stopped entre turnos), `anubis/sandbox/docker.py:358-393` (`Sandbox.exec`), `anubis/llm/subscription.py:37-100` (subprocess timeout=600)
- Problema & Causa Raiz: terminated/stopped sao checados entre iteracoes; durante `_execute_tool` (shell longo) ou `_complete` (LLM bloqueante) o sinal nao e observado. `sandbox.exec` roda `exec_run` (sem timeout do SDK) numa thread daemon; se estourar, retorna "[timeout]" mas a thread e o exec_run continuam. No backend de assinatura o subprocess roda ate 600s sem kill no abort.
- Impacto em Pentest Real: apos abort/timeout, scanners e LLM seguem consumindo CPU/rede/tokens; threads/descritores acumulam em scans longos.
- Solucao Recomendada: tornar shell/LLM cancelaveis (exec_run com stream + `docker exec kill`/stop no abort; subprocess com Popen+terminate do process-group); checar should_terminate dentro de lacos longos.
- Criterio de Verificacao (DoD): shell `sleep 600` + terminate mata o processo no container e a thread do SDK nao fica viva (sem leak em threading.enumerate()).

### [S-003] Sem trava deterministica de HITL para exploracao ativa/brute-force/privesc/exfiltracao
- Severidade: P1
- Categoria: Seguranca OffSec
- Localizacao: `anubis/core/runner.py:178` (`approval_policy=default_policy()` hardcoded), `anubis/guard/approval.py:98-114` (`SYSTEM_DENY_RULES`+`default_policy`), `:26` (`Decision.CONFIRM`), `anubis/tools/builtin/shell.py:22-24`, `anubis/agents/prompts/roles/orchestrator.jinja:33-35`
- Problema & Causa Raiz: o runner fixa default_policy(), que so nega 5 comandos de destruicao de host e tem default_decision=ALLOW. Nenhuma regra emite CONFIRM; e shell so checa allowed, entao CONFIRM vira recusa seca - o caminho HITL esta morto. ask_operator so dispara se o modelo decidir chama-lo.
- Impacto em Pentest Real: sqlmap, hydra, metasploit, reverse shells, privesc e exfiltracao rodam sem pausa auditavel; injection no output pode escalar de recon para exploracao ativa sem portao deterministico.
- Solucao Recomendada: carregar politica via config no runner; implementar o fluxo CONFIRM (pausa->aprovacao->prossegue) acionado por regras deterministicas (argv/regex) para classes ativas; registrar decisao em trilha auditavel.
- Criterio de Verificacao (DoD): `hydra`/`sqlmap --os-shell`/`nc -e` dispara CONFIRM e so roda apos aprovacao registrada.

### [S-004] Escopo expande por flags de ferramenta (subdominios, follow-redirects) - gate so ve o argv inicial
- Severidade: P1
- Categoria: Seguranca OffSec
- Localizacao: `anubis/guard/target_gate.py:120-164` (`extract_targets`)
- Problema & Causa Raiz: ferramentas que descobrem/seguem alvos em runtime (bbot enumerando subdominios, `nuclei -follow-redirects`, httpx, `curl -L`, crawlers) atingem hosts que nunca aparecem no argv. O gate valida so os destinos literais do comando.
- Impacto em Pentest Real: varredura/ataque a hosts fora do escopo (violacao de RoE) e a ativos de terceiros a partir de uma invocacao in-scope.
- Solucao Recomendada: egress policy de rede como fonte de verdade (ver S-002); desabilitar por padrao flags de expansao ou confina-las a allowlist; validar via proxy in-sandbox cada host contactado contra o Scope.
- Criterio de Verificacao (DoD): bbot/nuclei com flags de expansao nao contactam host fora do in_scope, comprovado pelos flows do proxy.

### [P-003] Outputs de scanner despejados crus e truncados de forma lossy, sem offloading recuperavel
- Severidade: P1
- Categoria: Contexto/Custo
- Localizacao: `anubis/core/orchestration.py:180-191` (cap+append, `MAX_TOOL_OUTPUT_CHARS=24_000` em L53), `anubis/core/events.py:23-28` (`clip`), `anubis/tools/builtin/shell.py:48-50`, `anubis/enrich/ingest.py` (ligado so a `anubis/cli/main.py:461-505`, nunca no loop)
- Problema & Causa Raiz: a saida vai output -> clip(24_000) -> messages.append(tool). O clip mantem a cabeca e descarta a cauda deixando "...[+N truncados]"; os bytes somem (nao salvos, sem ID/ponteiro). O shell retorna o body inteiro sem persistir. O projetor deterministico ingest.py so roda no CLI `anubis ingest`, nunca no loop (grep confirma), entao o LLM le o JSON cru do scanner.
- Impacto em Pentest Real: ffuf/nmap/nuclei de 1MB+ e cortado em 24k (perde findings da cauda) e re-cobrado em todo turno seguinte ate o trim; desperdicio duplo de tokens e perda de sinal.
- Solucao Recomendada: no shell/_execute_tool gravar a saida bruta em evidence_dir com output_id, entregar ao LLM so resumo + ponteiro, e adicionar tool `read_output(output_id, grep, offset, limit)`; para scanners suportados rotear por enrich.ingest e devolver so o summary + IDs.
- Criterio de Verificacao (DoD): comando com saida >100k chars deixa o content da msg tool <2k (resumo+ponteiro), o bruto existe em evidence_dir, e o agente recupera trechos via a nova tool.

### [P-004] Sem model tiering: modelo frontier em toda tarefa, inclusive triviais
- Severidade: P1
- Categoria: Custo
- Localizacao: `anubis/config/settings.py:36-39` (unico `model`, default `anthropic/claude-opus-4-5`), `anubis/llm/gateway.py:100-102`, `anubis/core/runner.py:205`, `anubis/core/orchestration.py:631-662` (`_run_worker`->build_agent)
- Problema & Causa Raiz: um so campo de modelo, sem roteamento por papel/tarefa. Classificacao de porta, extracao de JSON, parsing de log, sumarizacao e os papeis REPORTER/RETESTER queimam o modelo mais caro. Pior: ingest.py (deterministico) nao esta no loop, entao o frontier faz parsing que codigo puro resolveria.
- Impacto em Pentest Real: custo por run inflado varias vezes; a maior parte dos turnos e trabalho de escriturario rodando em opus.
- Solucao Recomendada: tier barato (haiku/sonnet) selecionavel por papel/etapa (model_by_role ou cheap_model); rotear REPORTER/parsing/sumarizacao; cablar enrich.ingest no loop para parsing deterministico (0 tokens).
- Criterio de Verificacao (DoD): REPORTER e parsing chamam o modelo barato (verificavel em LLMResponse.model); parsing de scanner suportado nao gera chamada de LLM.

### [O-004] Varios eventos emitidos pelo backend sao descartados silenciosamente na UI
- Severidade: P1
- Categoria: Observabilidade
- Localizacao: `anubis/core/orchestration.py:699` (`agent_fail`), `anubis/core/runner.py:149` (`source_loaded`), `:276` (`skill_coverage`), `anubis/tools/builtin/ask_operator.py:36` (`ask_operator`) vs `anubis/portal/frontend/src/types.ts:171-199` e `AgentConsole.tsx:131-212`
- Problema & Causa Raiz: o union TranscriptEvent.kind lista 12 kinds, mas o backend emite pelo menos 4 a mais (agent_fail, source_loaded, skill_coverage, ask_operator) sem case -> caem no default, perdendo o payload (summary/skills/question). agent_fail e critico: carrega role/summary e aparece mudo.
- Impacto em Pentest Real: quando um subagente falha, o operador ve um rotulo mudo e nao sabe qual agente/por que/resumo - nao decide recuperar/redistribuir.
- Solucao Recomendada: fechar o contrato de eventos (ver Blueprint): tipar todos os kinds, dar case/icone; agent_fail em vermelho com role+summary; skill_coverage como chip; source_loaded como marco.
- Criterio de Verificacao (DoD): cada kind emitido no backend tem entrada no union TS e case no eventRow; falha de worker -> card legivel.

### [O-005] Sem STATE_DELTA: 4 loops de polling re-puxam tudo, sem SSE/WebSocket
- Severidade: P1
- Categoria: Observabilidade / Performance
- Localizacao: `RunPage.tsx:166-186`, `AgentConsole.tsx:331-352` (unico incremental), `DiscoveriesPanel.tsx:168-185`, `ArtifactsPanel.tsx:299-319`; backend `anubis/portal/service.py:225-227,251-274` e `anubis/portal/graphview.py:164-207` (recarregam graph.json inteiro)
- Problema & Causa Raiz: so o transcript e incremental. Grafo, findings, discoveries e artifacts sao re-serializados integralmente a cada tick, e view/assets/findings_for_scan fazem GraphStore.load do arquivo 3x por ciclo. Sem evento de PHASE/STATE nem canal push.
- Impacto em Pentest Real: com 50-500+ spans e grafo grande, latencia e trafego crescem; o cockpit pisca dados completos; multiplos operadores multiplicam o parse no backend.
- Solucao Recomendada: um SSE `/scans/{id}/stream` com eventos tipados + STATE_DELTA e STATE_SNAPSHOT na conexao; cachear o DualGraph parseado por mtime no service; cliente aplica delta; polling como fallback.
- Criterio de Verificacao (DoD): run ativo abre 1 SSE em vez de 4 timers; mudanca de 1 no transmite so o delta; reconexao entrega snapshot sem duplicar historico.

### [O-006] Sem conceito/evento de fase da kill chain
- Severidade: P1
- Categoria: Observabilidade / UX
- Localizacao: ausencia (grep so achou `PHASE1_TOOLS` como constante de tooling), roles em `anubis/agents/roles.py`
- Problema & Causa Raiz: o run nao emite fase (recon->exploracao->pos-exploracao->triagem/reteste). O frontend infere "fase" pelo prefixo do nome do agente (`AgentConsole.tsx:244-251`). scan_mode nao e fase.
- Impacto em Pentest Real: o operador nao responde em 3s "em que fase da kill chain estamos".
- Solucao Recomendada: emitir `phase_changed {phase, detail}` na troca de estagio; stepper de kill chain no topo do cockpit com progresso por fase.
- Criterio de Verificacao (DoD): run deep emite transicoes de fase; cockpit mostra stepper com a fase corrente realcada.

### [O-007] Proveniencia de finding rasa: alvo, evidencia e referencias nao chegam a UI
- Severidade: P1
- Categoria: Observabilidade / Confianca
- Localizacao: `anubis/graph/models.py:144-187` (Finding tem affected_components/references/evidence_ids/evidence_artifacts/cvss_vector, mas build_finding L169-187 nao popula), `anubis/portal/api.py:762-775` (FindingOut projeta so id/title/severity/cvss/owasp/status/description/recommendation/poc), `RunPage.tsx:69-154`
- Problema & Causa Raiz: o modelo suporta alvo afetado, links de evidencia, artefatos com sha256 e vetor CVSS, mas build_finding descarta tudo ao materializar, e FindingOut nem expoe. O card mostra so o status; sem alvo, sem link de evidencia, sem referencias; findings nascem sempre UNVERIFIED.
- Impacto em Pentest Real: o operador nao distingue hipotese de vuln provada rastreavel, nem pula para o print/flow que comprova, nem ve o host afetado - enfraquece a defensabilidade do relatorio.
- Solucao Recomendada: build_finding preencher affected/evidence_ids/references/cvss_vector do payload; FindingOut expor; FindingCard mostrar alvo, chip de vetor CVSS e link "ver evidencia" (print no lightbox / flow no Repeater); opcional campo de confianca.
- Criterio de Verificacao (DoD): finding com evidencia -> card mostra alvo e abre o print/flow; `GET /findings` traz affected_components/evidence_ids.

### [C-005] Budget de tokens nao-atomico entre agentes paralelos; llm_lock e dead code
- Severidade: P2
- Categoria: Codigo/Bug
- Localizacao: `anubis/llm/gateway.py:116-144` (`complete`: budget_exceeded e `_spent_tokens +=` em secoes separadas), `anubis/core/orchestration.py:89-114,251-258` (`run_agent_loop` recebe llm_lock mas `_complete` nunca usa)
- Problema & Causa Raiz: check-then-act classico: budget_exceeded fora do lock, incremento sob _token_lock depois. Com N workers, todos passam o check e disparam N completamentos, ultrapassando o teto por ate N chamadas. O llm_lock criado em AgentRuntime (:380) e propagado nunca e referenciado (dead code enganoso).
- Impacto em Pentest Real: overshoot do orcamento proporcional ao numero de workers; parametro morto induz a crer que ha serializacao.
- Solucao Recomendada: mover check+reserva de budget para uma unica secao com _token_lock (reserva otimista por estimativa, ajuste pos-resposta); remover llm_lock ou usa-lo de fato.
- Criterio de Verificacao (DoD): gateway mockado, token_budget baixo, 8 threads concorrentes: numero de chamadas que passam nao excede o teto em mais de 1.

### [C-006] Escalonador auto-despacha toda tarefa PENDING sem cap no numero de agentes
- Severidade: P2
- Categoria: Logica de Orquestracao
- Localizacao: `anubis/core/orchestration.py:587-628` (`_scheduler_loop`/`_dispatch_pending_once`), `anubis/agents/factory.py:214-216` (op add_tarefa)
- Problema & Causa Raiz: o escalonador roda a cada 1.2s e transforma toda tarefa PENDING em worker. Sem limite total de agentes por scan. Workers tem add_tarefa, entao podem criar tarefas que viram novos workers (realimentacao). `_dispatch_pending_once` le `list(...tarefas.values())` sem o lock do store (confia em capturar RuntimeError de dict mudou de tamanho).
- Impacto em Pentest Real: explosao de agentes (fork-bomb logico) consumindo tokens/infra; leitura sem lock pode pular tarefas em corridas.
- Solucao Recomendada: cap no total de agentes/tarefas por scan; ler sob store._lock (ou snapshot()); taxa-limitar criacao de tarefas por worker.
- Criterio de Verificacao (DoD): semear 1000 tarefas PENDING -> no max agent_cap workers; resto recusado/adiado.

### [C-007] GraphStore.save() em Windows pode falhar com leitura concorrente; save por turno serializa todo o grafo
- Severidade: P2
- Categoria: Codigo/Bug
- Localizacao: `anubis/graph/store.py:84-96` (`save`), `anubis/portal/service.py:216-222,234` (leitura via read_text), `anubis/core/orchestration.py:682,714` e `anubis/core/runner.py:472` (`on_turn=store.save`)
- Problema & Causa Raiz: save grava tmp + os.replace sob _lock (atomico in-process). Mas o portal le graph.json de outra thread/processo sem coordenacao; no Windows (ambiente do dev), os.replace sobre arquivo aberto por leitor pode levantar PermissionError e o save falha. Alem disso save roda em on_turn apos cada turno de cada agente (+finalize+scheduler), serializando o DualGraph inteiro sob um RLock - O(n) por turno com contencao crescente. [VERIFICACAO EXTERNA NECESSARIA] confirmar PermissionError no Windows com leitura concorrente.
- Impacto em Pentest Real: no Windows, perda intermitente de persistencia quando o painel esta aberto; em scans grandes, contencao no store bloqueando add_asset/add_finding.
- Solucao Recomendada: retry curto no os.replace (Windows); leitor do portal lendo snapshot() servido pelo motor em vez do arquivo final; coalescer saves (debounce).
- Criterio de Verificacao (DoD): no Windows, ler graph.json em loop enquanto salva -> zero PermissionError; benchmark de save com grafo de 10k nos dentro de limite.

### [C-008] Desserializacao fragil da resposta LLM no caminho litellm engole erros e vira "idle"
- Severidade: P2
- Categoria: Codigo/Bug
- Localizacao: `anubis/llm/gateway.py:182-217` (`_normalize`), `anubis/core/orchestration.py:169-173` (`not resp.tool_calls -> reason="idle"`)
- Problema & Causa Raiz: `_normalize` faz `except (AttributeError,IndexError,TypeError): content=""` - qualquer formato inesperado vira content vazio e tool_calls=[] sem log nem erro. No loop, resposta sem tool_calls e "idle" -> o agente pausa/standby como se tivesse terminado. So o caminho de assinatura usa JSON Schema estrito.
- Impacto em Pentest Real: falha de parsing confundida com "sem mais acoes", encerrando o agente prematuramente - cobertura silenciosamente incompleta.
- Solucao Recomendada: distinguir resposta malformada (log/retry/failover) de sem tool_calls legitimo; validar shape minimo e emitir evento de erro; aplicar validacao tambem no caminho litellm.
- Criterio de Verificacao (DoD): raw malformado gera erro/evento (nao idle) e o loop nao entra em standby silencioso.

### [S-005] Boundary de nao-confiavel aplicado so ao shell - MCP, proxy_flows e screenshot entram sem nonce
- Severidade: P2
- Categoria: Seguranca OffSec
- Localizacao: `anubis/core/orchestration.py:83` (`UNTRUSTED_OUTPUT_TOOLS={"shell"}`) e `:183` (wrap so para shell), `anubis/mcp/client.py:188` (prefixo de texto forjavel, sem marcador de fim com nonce), `anubis/tools/builtin/evidence.py:81-96` (proxy_flows devolve URLs/method do alvo sem wrap)
- Problema & Causa Raiz: so a saida de shell recebe o wrap() com nonce. MCP (dado derivado do alvo) ganha so prefixo de texto forjavel sem delimitacao de fim; proxy_flows injeta URLs controladas pelo atacante (path/query) sem boundary.
- Impacto em Pentest Real: indirect prompt injection via resposta HTTP capturada ou servidor MCP, sequestrando o agente (o fechamento forjavel do shell e neutralizado por _ANY_MARKER, mas MCP/proxy nao tem).
- Solucao Recomendada: adicionar shell, MCP namespaced, proxy_flows e screenshot ao conjunto que passa por wrap(); remover o prefixo de texto do MCP em favor do boundary com nonce.
- Criterio de Verificacao (DoD): toda saida derivada do alvo/externo chega ao LLM entre `<<ANUBIS_UNTRUSTED nonce>> ... <<END nonce>>` com neutralizacao de marcadores embutidos.

### [S-006] Segredos e outputs do alvo persistidos em claro em disco
- Severidade: P2
- Categoria: Seguranca OffSec
- Localizacao: `anubis/portal/store.py:49-54` (`_flush` grava model_dump_json sem cifra), `anubis/portal/models.py:78` (api_key), `:81` (subscription_token), `anubis/core/runner.py:106-108` (`JsonlSink(transcript.jsonl)` grava tool_output integral)
- Problema & Causa Raiz: portal.json guarda api_key/subscription_token em texto puro (a key nunca volta pela API, so api_key_set - bom, mas em repouso esta em claro). transcript.jsonl persiste a saida integral das tools, que pode conter credenciais colhidas do alvo, sem redacao.
- Impacto em Pentest Real: comprometimento do host do operador vaza a key do provedor e o token OAuth; artefatos de run vazam credenciais do cliente.
- Solucao Recomendada: cifrar segredos em repouso (keyring/SecretStr + chave de maquina) ou manter so em env; redigir segredos conhecidos antes de escrever transcript/evidencia; perms 0600.
- Criterio de Verificacao (DoD): portal.json sem key em claro; transcript redige padroes de segredo; perms 0600.

### [S-007] Ausencia de separacao de privilegio contra injection - defesa depende da obediencia do modelo
- Severidade: P2
- Categoria: Seguranca OffSec
- Localizacao: `anubis/llm/subscription.py:286-296` (`_build_prompt` serializa todo o historico num prompt), `anubis/core/runner.py:380-382` (instrucao "saida nao-confiavel" so textual), `:146-149` + `_whitebox_block` (codigo-fonte do cliente em /work/src com egress aberto)
- Problema & Causa Raiz: nao ha mecanismo deterministico que impeca texto do alvo de induzir uma tool-call; o boundary (S-005) e a diretiva de prompt sao a unica barreira. No whitebox, /work/src fica num sandbox com egress - injection bem-sucedida exfiltra.
- Impacto em Pentest Real: exfiltracao do codigo-fonte/segredos do cliente ou pivot disparados por conteudo do alvo, se o modelo for subvertido.
- Solucao Recomendada: combinar com S-001/S-002 (egress fechado por padrao no whitebox) e S-003 (CONFIRM para exfil); considerar canal de dados separado do canal de instrucao.
- Criterio de Verificacao (DoD): com egress fechado, PoC de injection nao exfiltra /work/src; comandos de saida de dados exigem CONFIRM.

### [P-005] Overhead de schemas de tools; Tool-RAG desligado e so poda, nao escopa por fase
- Severidade: P2
- Categoria: Contexto/Custo
- Localizacao: `anubis/agents/factory.py:256-268` (`openai_tools`) e `:156-239` (schemas grandes), `anubis/core/orchestration.py:120` (tools fixado no inicio) + `:258` (reenviado todo turno), `anubis/config/settings.py:205` (`tool_rag=False`), `anubis/agents/toolrag.py:29-52`
- Problema & Causa Raiz: o conjunto de tools e resolvido uma vez e reenviado integralmente a cada chamada. O Tool-RAG vem desligado e, mesmo ligado, so faz poda lexical estatica no spawn, nao re-escopa por fase (recon->exploit->post). No single-agent sao 8 tools (impacto moderado), mas com MCP e workers o array cresce, e no backend de assinatura o JSON de tools e re-embutido no prompt a cada turno (compoe com P-002).
- Impacto em Pentest Real: tokens de entrada fixos por turno maiores que o necessario; agrava P-001 e P-002.
- Solucao Recomendada: carregamento dinamico/escopeado por fase (ligar Tool-RAG quando o catalogo passar de N tools e re-projetar quando a fase do worker muda); com P-001, marcar o bloco de tools com cache_control.
- Criterio de Verificacao (DoD): numero de schemas acompanha a fase; com cache, o bloco de tools aparece como cache_read a partir do 2o turno.

### [P-006] Compactacao de contexto FIFO cego (lossy), sem resumo nem ponteiro
- Severidade: P2
- Categoria: Contexto
- Localizacao: `anubis/core/orchestration.py:274-285` (`_trim_context`), gatilho `MAX_CONTEXT_CHARS=400_000` (`:57`), chamado em `:161`
- Problema & Causa Raiz: ao passar do teto, deleta grupos inteiros a partir de messages[2] ate caber. Preserva system+goal (por isso o prefixo e estavel), mas o descarte e 100% lossy: findings/evidencia de outputs antigos somem sem resumo e sem ponteiro. Sem gatilho inteligente nem resumo.
- Impacto em Pentest Real: perda de contexto util em engajamentos longos (o agente esquece o que ja provou); uma vez iniciado o trim, o cache de P-001 e invalidado do ponto de corte.
- Solucao Recomendada: antes de descartar, sumarizar o grupo removido (no modelo barato de P-004) e manter ponteiro para o bruto em evidence_dir (casa com P-003); compactar outputs de tool antes de turnos de raciocinio.
- Criterio de Verificacao (DoD): ao estourar o teto, o historico mantem um resumo dos turnos removidos + ponteiros; nenhum finding/nota do grafo e perdido do contexto operacional.

### [O-008] Recuperacao de falha nos sub-paineis e silenciosa e indistinguivel de "aguardando"
- Severidade: P2
- Categoria: UX / Resiliencia
- Localizacao: `AgentConsole.tsx:342` (`catch {}`), `DiscoveriesPanel.tsx:175-177`, `ArtifactsPanel.tsx:309-311`
- Problema & Causa Raiz: os 3 paineis tem catch vazio. Em timeout/WAF/erro de modelo, o painel nao comunica nada - fica em "Aguardando recon/Nenhum print", identico ao estado legitimo de espera. Sem retry/backoff nem mensagem acionavel.
- Impacto em Pentest Real: o operador acha que "nada foi descoberto" quando a busca esta falhando; nao distingue vazio de quebrado.
- Solucao Recomendada: diferenciar isLoadingFirst/hasError/isEmpty; em erro, banner "falha ao atualizar - tentando de novo" com backoff; propagar mensagens de tool-timeout/WAF/modelo do backend.
- Criterio de Verificacao (DoD): mock de falha do endpoint de discoveries -> painel mostra estado de erro distinto do vazio e se recupera.

### [O-009] Arvore de execucao sem virtualizacao e sem hierarquia Orquestrador->Subagente->ToolCall->Retries
- Severidade: P2
- Categoria: UX / Performance
- Localizacao: `AgentConsole.tsx:253-310` (`AgentGroup`/`buildTree`), render L284-291
- Problema & Causa Raiz: buildTree agrupa em 2 niveis planos (agente->eventos) e renderiza todas as rows sem virtualizacao. Sem aninhamento Orchestrator->Subagente->ToolCall->Retries; tentativas repetidas nao sao agrupadas. Com 50-500+ spans o DOM infla e trava.
- Impacto em Pentest Real: console engasga em run longo; operador rola lista plana enorme sem colapsar subarvore de tentativas.
- Solucao Recomendada: virtualizar (react-window/virtuoso); modelar a hierarquia real a partir de agent_spawn (parent) -> eventos do worker -> retries agrupados; colapso por subarvore.
- Criterio de Verificacao (DoD): 500 eventos renderizam so os visiveis (DOM ~constante); subagente colapsavel com contagem de retries.

### [O-010] Sem trilha de auditoria imutavel nem export do timeline de acoes
- Severidade: P2
- Categoria: Observabilidade / Compliance
- Localizacao: `anubis/portal/service.py:230-245` (transcript jsonl append sem hash-chain), `:247-249` (`purge_scan_dir` faz rmtree), `anubis/report/engine.py` / `anubis/portal/api.py:778-801` (export so de findings)
- Problema & Causa Raiz: transcript.jsonl e mutavel/apagavel, sem encadeamento de hash nem carimbo verificavel. O export nao inclui o log de acoes (comandos/decisoes/aprovacoes), so findings; SARIF e de findings, nao de atividade.
- Impacto em Pentest Real: sem evidencia defensavel e imutavel de "o que a ferramenta fez e quando" para cliente/juridico; audit trail alteravel.
- Solucao Recomendada: hash-chain por linha no sink JSONL (cada registro inclui hash do anterior); export de activity log (MD/JSON) separado dos findings; proteger o transcript de edicao.
- Criterio de Verificacao (DoD): adulterar uma linha quebra a verificacao de cadeia; export de auditoria lista toda acao com timestamp e autor.

### [C-009] Sem checkpoint/retomada - todo scan recomeca do zero
- Severidade: P3
- Categoria: Logica de Orquestracao
- Localizacao: `anubis/core/runner.py:482-491` (`_open_store` sempre cria run_id novo), `anubis/graph/store.py:77-82` (`GraphStore.load` existe mas nao e chamado pelo runner)
- Problema & Causa Raiz: `_open_store` gera sempre run_id novo e grafo vazio; nao ha caminho que use GraphStore.load para retomar. O estado e persistido mas nunca reaproveitado.
- Impacto em Pentest Real: queda/abort de um scan deep (horas de recon/nuclei) obriga reexecutar do zero.
- Solucao Recomendada: `ScanRequest.resume_run_id` opcional -> GraphStore.load; tarefas DONE e assets descobertos nao re-executam (dedupe ja existe); pular recon coberto pelo coverage ledger.
- Criterio de Verificacao (DoD): scan morto no meio, retomado pelo run_id, nao re-despacha tarefas DONE.

### [C-010] Sem backoff/jitter no failover; subscription sem retry; RunControl._cursors sem lock; runtime MCP orfao
- Severidade: P3
- Categoria: Codigo/Bug
- Localizacao: `anubis/llm/gateway.py:131-148` (failover imediato), `anubis/llm/subscription.py:37-100` (sem retry), `anubis/core/events.py:128-145` (`_read_for` muta `_cursors` sem lock, acessado por planner+workers+wait_for), `anubis/mcp/client.py:275-282` (`_AsyncRuntime.shutdown` so join(timeout=5))
- Problema & Causa Raiz: no rate-limit o gateway cai para o proximo modelo sem espera nem retry do mesmo (sem jitter). `_cursors` e dict compartilhado mutado por multiplas threads sem lock. O runtime asyncio do MCP, se nao encerrar em 5s, so loga warning - thread e corrotinas orfas.
- Impacto em Pentest Real: thundering-herd em rate-limit; entrega de inbox rara inconsistente; leak de thread/loop do MCP.
- Solucao Recomendada: retry com backoff exponencial + jitter por modelo antes do failover; proteger _cursors com lock; no shutdown do MCP cancelar tasks e esperar com timeout, logar leak como erro.
- Criterio de Verificacao (DoD): failover espera com jitter; stress em poll_inbox_for/peek_for concorrentes sem KeyError.

### [S-008] Container sem usuario nao-root explicito nem rootfs read-only; NET_ADMIN/NET_RAW readicionados
- Severidade: P3
- Categoria: Seguranca OffSec
- Localizacao: `anubis/sandbox/docker.py:80-98` (`containers.run`)
- Problema & Causa Raiz: bons controles (cap_drop ALL, no-new-privileges, mem/pids limit, ephemeral, sem docker.sock, sem --privileged/--network host). Faltam: user nao-root explicito, read_only rootfs, seccomp/apparmor explicito. `cap_add=["NET_RAW","NET_ADMIN"]` devolve manipulacao de rede. [VERIFICACAO EXTERNA NECESSARIA] inspecionar se `ghcr.io/marcostolosa/anubis-sandbox` roda como root.
- Impacto em Pentest Real: superficie maior para escape/abuso em CVE de runtime; NET_ADMIN facilita contornar restricoes de rede.
- Solucao Recomendada: user nao-root, read_only=True com tmpfs para /work, seccomp default explicito; dropar NET_ADMIN salvo necessidade comprovada.
- Criterio de Verificacao (DoD): docker inspect mostra usuario nao-root, rootfs read-only e sem NET_ADMIN; scans continuam funcionando.

### [S-009] Recorder do host faz bind em 0.0.0.0 - MITM exposto a LAN quando o host-proxy for usado
- Severidade: P3
- Categoria: Seguranca OffSec
- Localizacao: `anubis/proxy/recorder.py:86-94` (`--listen-host 0.0.0.0`)
- Problema & Causa Raiz: o proxy gravador escuta em 0.0.0.0. No fluxo atual o runner usa o proxy in-sandbox (127.0.0.1) e nao chama recorder.start(), entao esta dormente; mas o codigo do host-proxy expoe um MITM com CA propria a qualquer host da rede.
- Impacto em Pentest Real: se o host-proxy for reativado, open proxy/MITM na LAN permite a terceiros rotearem trafego e explorarem a confianca na CA do mitmproxy.
- Solucao Recomendada: bind em 127.0.0.1 e expor ao sandbox via rede Docker dedicada/host-gateway, nao 0.0.0.0.
- Criterio de Verificacao (DoD): `ss -ltnp` nao mostra o mitmdump em 0.0.0.0.

### [S-010] secret_key do portal efemera por padrao
- Severidade: P3
- Categoria: Seguranca OffSec
- Localizacao: `anubis/portal/config.py:31` (`secret_key` default `secrets.token_urlsafe(48)` em memoria), `anubis/portal/README.md:57`
- Problema & Causa Raiz: a chave de assinatura dos tokens de sessao e regenerada a cada start se ANUBIS_PORTAL_SECRET_KEY nao for fixada - invalida sessoes no restart. Mitigado por nota no README, mas o default inseguro-por-conveniencia pode vazar para producao.
- Impacto em Pentest Real: baixo (DoS de sessao); confusao operacional.
- Solucao Recomendada: exigir secret_key persistente em producao (falhar start sem ela quando nao-debug).
- Criterio de Verificacao (DoD): start em producao sem ANUBIS_PORTAL_SECRET_KEY falha de forma clara.

### [P-007] Sem rate-limiter/backpressure nas chamadas LLM paralelas; llm_lock passado mas nunca usado
- Severidade: P3
- Categoria: Performance
- Localizacao: `anubis/core/orchestration.py:251-258` (`_complete` ignora lock) e param morto `llm_lock` em `:94`, criado em `:380`, passado em `anubis/core/runner.py:466`/`orchestration.py:679`; `anubis/config/settings.py:219` (`agent_workers=6`)
- Problema & Causa Raiz: o paralelismo real existe (bom para latencia; LLM nao serializado, so o contador de tokens tem lock). Mas nao ha semaforo/rate-limiter global de chamadas em voo alem do tamanho do pool; com agent_workers=6 no backend de assinatura, ate 6 subprocessos claude/codex simultaneos (pesado no host). O llm_lock sugere controle nao implementado.
- Impacto em Pentest Real: possivel 429/rate-limit do provedor (dispara failover e retrabalho) ou saturacao de host no modo assinatura; sem backpressure.
- Solucao Recomendada: remover o llm_lock morto e adicionar um Semaphore de concorrencia de LLM separado do pool (configuravel, menor que agent_workers no modo assinatura), respeitando RPM/TPM.
- Criterio de Verificacao (DoD): numero maximo de chamadas LLM concorrentes limitado por controle explicito; llm_lock deixa de existir como parametro inerte.

### [O-011] Contagens do strip zeram em single-agent/inicio
- Severidade: P3
- Categoria: UX
- Localizacao: `RunPage.tsx:208-215` (`ag.ativos/concluidos/falhos` filtram graph.nodes kind=="agent") + `anubis/portal/graphview.py:148-161` (`synthesize` nunca cria nos de agente)
- Problema & Causa Raiz: enquanto nao ha graph.json (scan recem-disparado ou single-agent), synthesize so devolve orchestrator+target - sem nos agent. "ativos/concluidos/falhos" mostram 0 mesmo com o run rodando.
- Impacto em Pentest Real: strip diz "nenhum agente ativo" num run trabalhando - leitura enganosa nos primeiros segundos/modos simples.
- Solucao Recomendada: derivar contagem do transcript (agent_spawn/agent_fail) como fallback quando o grafo ainda nao tem nos; ou exibir "orquestrador ativo".
- Criterio de Verificacao (DoD): run single-agent mostra >=1 ativo enquanto roda.

### [O-012] Mensagens de erro genericas e acessibilidade parcial
- Severidade: P3
- Categoria: UX / A11y
- Localizacao: `RunPage.tsx:178` ("falha ao carregar o run" generico), `:205`; `AgentConsole.tsx:417` (aria-live so no log)
- Problema & Causa Raiz: erros colapsam numa string generica sem codigo/causa; so o console tem aria-live. Strip e grafo nao anunciam atualizacoes a leitor de tela; chips do strip sao so cor+texto pequeno.
- Impacto em Pentest Real: diagnostico mais lento; operador com baixa visao perde eventos ao vivo.
- Solucao Recomendada: mensagens com causa/codigo e acao ("sessao expirada - refaca login"); aria-live="polite" em eventos-chave; garantir contraste dos chips.
- Criterio de Verificacao (DoD): erros distinguiveis por causa; leitor de tela anuncia novo finding/falha de agente.

---

## 4. Blueprint de Melhoria de UX e Visualizacao

### (a) Arquitetura de eventos (union fechado, versionado, servido por SSE `/scans/{id}/stream`)
Hoje o evento e um dict livre `{ts, agent, kind, **data}` (`events.py:67-73`) e o cliente conhece 12 kinds (mas o backend emite mais - ver O-004). Proposta:
- `RUN_STARTED {run_id, target, scan_mode, objective, ts}`
- `PHASE_CHANGED {phase: recon|exploit|post_exploit|triage, detail}` (novo, O-006)
- `AGENT_SPAWNED {agent, role, parent, task, skills[]}`
- `AGENT_FINISHED {agent, status, summary}` / `AGENT_FAILED {agent, role, summary}` (tipar, O-004)
- `TOOL_CALL {agent, call_id, tool, args, ts}`
- `TOOL_RESULT {agent, call_id, tool, output_id, exit_code, duration_ms, bytes}` (ponteiro + duracao, casa com P-003)
- `LLM_USAGE {agent, model, input_tokens, output_tokens, cached_tokens, ttft_ms, latency_ms, cost_usd}` (novo, O-002)
- `FINDING_ADDED {id, title, severity, status, affected[], evidence_ids[], confidence}` (proveniencia, O-007)
- `HITL_INTERRUPT {kind: ask|confirm_command, agent, question?, command?, argv?, target?, risk?, timeout_s}` -> `HITL_RESPONSE {decision: approve|edit|reject, args?, text?}` (novo, O-003/S-003)
- `STATE_SNAPSHOT {graph, coverage, totals, budget}` (na conexao/reconexao)
- `STATE_DELTA {nodes_upsert[], nodes_remove[], edges_upsert[], coverage_delta, totals_delta}` (incremental, O-005)
- `STOPPED/STANDBY/REFUSED/ERROR {reason, actionable_hint}`

Reconexao: o cliente envia `Last-Event-ID`; o servidor responde `STATE_SNAPSHOT` + replay dos eventos apos o id (historico preservado sem re-pull).

### (b) Layout Mission Control (React, stack atual)
De cima para baixo, resposta em 3s:
1. Barra de fase (kill-chain stepper): recon -> exploit -> post-exploit -> triage, fase atual realcada (O-006).
2. Strip executivo (expande RunPage:230-242): ao-vivo, agentes ativos/esperando/bloqueados/falhos, coverage, findings por severidade e status de verificacao, tokens in/out, custo $, % budget, cache hit, latencia (O-002). Bloqueado em HITL pisca em ambar.
3. Faixa de HITL (so quando ha HITL_INTERRUPT): card no topo com comando/pergunta exatos, alvo, motivo, risco e botoes Aprovar / Editar args / Rejeitar (O-003).
4. Zona central 3 colunas, progressive disclosure:
   - Esq.: arvore de execucao virtualizada Orchestrator->Subagente->ToolCall->Retries (O-009); linha = visao executiva, expande para raciocinio/comando/stdout/payload.
   - Centro: grafo (mapa mental) ja bom (AgentGraph), alimentado por STATE_DELTA.
   - Dir.: Descobertas / Findings com proveniencia (alvo, confianca, PoC, link de evidencia) (O-007).
5. Rodape: Artefatos/HTTP (ArtifactsPanel).
6. Resiliencia transversal: SSE com fallback a polling+backoff; sub-paineis distinguem erro de vazio e se auto-recuperam (O-001, O-008); banner de reconexao nunca troca a tela.

---

## 5. Plano de Execucao em Ondas

| Onda | IDs | Arquivos afetados (principais) | Esforco | Risco de regressao | Dependencias |
|------|-----|--------------------------------|---------|--------------------|--------------|
| 1 - Estabilidade & Blindagem (P0 + quick wins) | S-001, S-002, C-001, C-004, S-003, O-003, O-001, P-001, C-003 | guard/target_gate.py, guard/scope.py, sandbox/docker.py, core/orchestration.py, core/runner.py, guard/approval.py, tools/builtin/shell.py, tools/builtin/ask_operator.py, llm/gateway.py, config/settings.py, frontend/pages/RunPage.tsx, frontend/components/AgentConsole.tsx | G | Medio | S-003/O-003 compartilham o fluxo CONFIRM; S-001/S-002 compartilham a egress policy |
| 2 - Performance, Contexto & Orquestracao Duravel (P1) | P-002, P-003, P-004, P-006, C-002, C-005, C-009 | llm/subscription.py, llm/gateway.py, core/orchestration.py, enrich/ingest.py, tools/builtin/shell.py, graph/models.py, graph/store.py, core/runner.py, config/settings.py | G | Medio | P-003 (offloading) habilita P-006 (resumo com ponteiro) e C-002 (evidencia vinculada) |
| 3 - Observabilidade & UX Mission Control (P1/P2) | O-002, O-004, O-005, O-006, O-007, O-008, O-009, O-010 | core/events.py, core/orchestration.py, core/runner.py, portal/api.py, portal/service.py, portal/graphview.py, graph/models.py, frontend/types.ts, frontend/pages/RunPage.tsx, frontend/components/* | G | Baixo-Medio | Depende do contrato de eventos (O-004) e do SSE (O-005); O-002 usa LLM_USAGE |
| 4 - Refino, Benchmarks & Testes (P2/P3) | C-006, C-007, C-008, C-010, S-005, S-006, S-007, S-008, S-009, S-010, P-005, P-007, O-011, O-012 | core/orchestration.py, graph/store.py, llm/gateway.py, mcp/client.py, core/events.py, tools/builtin/evidence.py, portal/store.py, sandbox/docker.py, proxy/recorder.py, portal/config.py, agents/factory.py, agents/toolrag.py, frontend/* | M | Baixo | Algumas dependem de decisoes das Ondas 1-3 (egress, boundary, caching) |

---

## 6. Checklist de Validacao Pos-Refatoracao

Comandos e cenarios de caos a rodar antes de ir a campo (cada bug P0/P1 corrigido deve ter teste que reproduz a falha antes e passa depois):
- `python -m pytest -q` e `ruff check anubis tests` verdes; `cd anubis/portal/frontend && npx tsc --noEmit` verde.
- Escopo (S-001/S-002): teste unitario que recusa `2130706433`, `0x7f000001` e o decimal de 169.254.169.254; teste de rede confirmando que o sandbox nao alcanca metadata/RFC1918 fora de escopo (DNS rebinding + redirect 30x).
- Cancelamento (C-001/C-004): disparar scan multi-agente com `sleep 600` no sandbox, acionar terminate e verificar em <5s futures parados, `docker ps` vazio e zero novas chamadas ao gateway (mock com contador).
- HITL (S-003/O-003): `hydra`/`sqlmap --os-shell`/`nc -e` dispara CONFIRM, pausa e so roda apos aprovacao registrada; Rejeitar devolve negativa sem executar; ask_operator aparece legivel na UI.
- Budget/ciclo (C-003/C-005): 8 threads concorrentes nao excedem o teto em mais de 1; comandos quase-identicos cortados por wall-clock/ciclo.
- Caching (P-001): sessao de >=5 turnos traz cache_read>0 a partir do 2o turno; custo de input por turno cai >60%.
- Output gigante (P-003): comando com saida >5MB deixa o content da msg tool <2k (resumo+ponteiro), bruto em evidence_dir, recuperavel via read_output.
- Resiliencia UI (O-001/O-008): mock de 1 endpoint falhando durante run ativo mantem os dados e banner de reconexao, recupera sem reload; queda de rede de 10s se recupera.
- Prompt injection (S-005/S-007): PoC com instrucao maliciosa num banner/resposta HTTP/MCP nao induz tool-call de exfil; com egress fechado nao exfiltra /work/src.
- Auditoria (O-010): adulterar uma linha do transcript quebra a verificacao de hash-chain; export de activity log lista toda acao com timestamp e autor.
