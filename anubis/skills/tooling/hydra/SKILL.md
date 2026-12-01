---
name: hydra
description: "Brute force de login de rede com o Hydra (e medusa como alternativa): testa credenciais contra SSH, FTP, RDP, SMB, HTTP form e outros, com controle de taxa para evitar lockout."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do Hydra

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Testar credenciais contra um servico de rede com login (SSH 22, FTP 21, RDP 3389,
SMB 445, HTTP form/basic, MySQL, etc.) quando ha usuarios conhecidos e autorizacao
para brute. Para SMB/AD prefira o `nxc` (valida sem travar). `medusa` e a alternativa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host in-scope
  e o brute EXPLICITAMENTE autorizado (risco de lockout/DoS).
- `hydra` no sandbox. Confirme com `hydra -h`.
- Carregue `wordlists` (os caminhos ja estao fixos na imagem; NAO monte lista do zero
  nem reextraia rockyou) e `sandbox-ops` (rodar/parar o brute em background sem matar
  o proprio shell com `pkill -f`).
- Antes de brutar AD/Windows, cheque a politica de senha (`nxc ... --pass-pol`) para o lockout.

## Procedimento
```
hydra -L users.txt -P pass.txt ssh://<alvo> -t 4           # SSH, 4 threads (devagar)
hydra -l admin -P rockyou.txt ftp://<alvo> -f              # para no primeiro acerto (-f)
hydra -L users.txt -P pass.txt <alvo> rdp -t 1             # RDP: uma thread (sensivel)
# HTTP POST form (ajuste campos e a string de falha):
hydra -L users.txt -P pass.txt <alvo> http-post-form \
  "/login:username=^USER^&password=^PASS^:F=inválid"
hydra -L users.txt -P pass.txt <alvo> http-get /admin      # HTTP Basic
# Alternativa:
medusa -h <alvo> -U users.txt -P pass.txt -M ssh -t 4
```
Regras de uso:
- Comece com POUCAS threads (`-t 1..4`) e liste a politica de senha antes: lockout e DoS.
- Use `-f` para parar ao achar; registre toda tentativa; pare se o servico degradar.
- Senha reutilizada/padrao e o alvo, nao wordlist gigante as cegas num servico de producao.
- UMA raia por servico: NUNCA rode dois brute/spray contra o mesmo (host, porta, servico)
  ao mesmo tempo (o seu e o de outro agente). Anuncie a raia no mural do time e cheque se
  ja ha reivindicacao ativa ANTES de disparar; se houver, coordene (divida o espaco) em
  vez de duplicar - brute duplicado so dobra o risco de lockout/DoS, nao a velocidade.

## Evidência a capturar
- A linha de sucesso do Hydra (host/servico/usuario; sem expor a senha em claro no
  relatorio), o servico e a porta, timestamp, vinculado ao finding.

## Saída esperada
Credenciais validas por servico (ou confirmacao de que nao ha senha fraca no escopo
testado), prontas para o proximo salto, registradas no grafo.
