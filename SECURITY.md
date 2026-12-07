# Política de Segurança

Este documento é sobre vulnerabilidades **no próprio 4NUB15** (o orquestrador, o portal,
a CLI, o guard, o sandbox). Não é sobre uso da ferramenta contra alvos: para isso valem a
RoE do seu engajamento e o aviso de uso autorizado do README.

## Versões suportadas

O 4NUB15 ainda está em desenvolvimento ativo (0.x). Só a versão mais recente do branch
`master` recebe correção de segurança. Não há suporte retroativo a versões antigas.

| Versão | Suporte |
|--------|---------|
| `master` (mais recente) | Sim |
| Anterior | Não |

## Como reportar

**Não abra issue pública para falha de segurança.** Use o canal privado do GitHub:

1. Vá na aba **Security** do repositório.
2. Clique em **Report a vulnerability** (private vulnerability reporting).
3. Descreva o impacto, os passos pra reproduzir e, se tiver, um PoC mínimo.

Isso abre um advisory privado que só você e os mantenedores enxergam até a correção sair.

## O que incluir

- Componente afetado (orchestrator, guard, portal, CLI, sandbox, skill).
- Versão ou commit (`git rev-parse HEAD`).
- Passos pra reproduzir, do zero.
- Impacto esperado (ex: bypass do guard/escopo, RCE no host, exposição de credencial,
  SSRF a partir do sandbox, leitura de arquivo fora do escopo).
- PoC mínimo, quando aplicável.

## O que esperar

- Confirmação de recebimento em poucos dias.
- Triagem e, se procede, correção no `master` com crédito ao reporter (se quiser).
- Divulgação coordenada: a falha vira pública só depois da correção disponível.

## Fora de escopo

- Uso do 4NUB15 contra alvos não autorizados (isso é responsabilidade do operador).
- Falhas nos alvos que você testa com a ferramenta (reporte ao dono do alvo / programa).
- Comportamento esperado de um tool ofensivo rodando dentro do seu próprio escopo.

## Área sensível

O **guard** (revalidação de RoE/escopo) e o **sandbox** (isolamento das ferramentas) são
os pontos mais críticos: qualquer bypass que permita atingir destino fora do escopo, ou
escapar do container pro host do operador, é tratado com prioridade máxima.
