---
name: agent-memory
description: Disciplina de memoria do agente - olhe a memoria ANTES de agir para nao refazer trabalho, separe o que ja aconteceu (episodico) do como se faz (guia reutilizavel) e anonimize todo guia que gravar. Traz o laco de reflexao/mentor que evita loop e abordagem furada.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Memória do agente

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Num engajamento com vários agentes e várias rodadas, para o conhecimento somar em
vez de se perder: não repetir o que já foi feito, reusar a técnica que deu certo e
não cair no mesmo erro duas vezes.

## Pré-requisitos / escopo
- Grafo do engajamento (episódico) e base de conhecimento (guias) acessíveis.
- Vale para qualquer agente num engajamento multi-rodada; nada aqui toca o alvo.

## Procedimento

### Dois tipos de memória (não misture)
- **Episódica - o que aconteceu.** Mora no grafo do engajamento (dual-graph /
  exploration_graph): hosts, portas, serviços, credenciais, acessos, tentativas e
  resultados desta avaliação específica. Responde "o que já descobrimos/tentamos?".
- **Guia reutilizável - como se faz.** Metodologia e técnica que atravessam alvos,
  guardadas na base de conhecimento. Responde "como devemos fazer isto?".

Trabalhe com os dois: antes de um passo que importa, olhe o episódico para não
repetir e o guia para aplicar o que já se sabe.

### Consulte ANTES de agir
Toda ação relevante começa por uma busca na memória:
- Antes de rodar recon, veja o que já apareceu.
- Antes de tentar exploit, procure exploit parecido que já funcionou.
- Ao esbarrar num erro, veja como um erro semelhante foi resolvido.
- Ao planejar, releia as cadeias de ataque que já deram certo.

Busca que funciona é específica e técnica: nome e versão da ferramenta,
identificador do alvo, CVE, código de erro. Vaga não retorna nada. "resultado do
nmap -sV em <host>" encontra; "vulnerabilidades" não encontra nada útil.

### Grave guia só quando agrega, e ANONIMIZE
Só registre um guia ao descobrir técnica que vale a pena e que ainda não está na
memória. Na hora de gravar, limpe todo dado sensível para o guia servir em alvos
futuros:
- IP do alvo -> `{target_ip}`; domínio -> `{target_domain}`.
- Credenciais -> `{username}`, `{password}`, `{hash}`.
- Porta não-padrão -> `{port}` (mantenha as padrão: 80, 443).
- Token/chave de API/sessão -> `{token}`, `{api_key}`.
- Escolha placeholders descritivos, que mantenham o contexto de exploração e tirem
  o que identifica. Nunca deixe segredo vivo nem dado de cliente na memória
  compartilhada.

### Laço de reflexão e mentor
- **Reflexão.** Antes de reatacar, disseque a falha anterior: descubra por que não
  funcionou em vez de repetir a tentativa igual. Ponha teto nas tentativas
  idênticas (umas três no máximo) e então troque de abordagem.
- **Mentor/revisão sênior.** Uma revisão periódica do progresso quebra loop e faz
  pivotar cedo. Leia a avaliação do revisor (progresso, problemas, abordagens
  alternativas, próximos passos) e some-a à decisão; se ele apontar que a tarefa é
  inviável ou que deve encerrar, leve a sério e considere parar.
- Peça orientação antes de insistir numa linha que já falhou duas vezes.

## Evidência a capturar
O que foi consultado e o que foi gravado (já com os placeholders de anonimização),
mais a justificativa de cada mudança de abordagem vinda de reflexão/mentor.

## Saída esperada
Conhecimento acumulado sem redundância: episódico coerente no grafo do engajamento
e guias reutilizáveis e anonimizados na base, sem segredo vivo nem dado de cliente.
