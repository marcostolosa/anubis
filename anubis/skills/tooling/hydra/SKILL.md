---
name: hydra
description: "Brute force e teste de credenciais em servicos de rede com o Hydra (e o medusa como alternativa): SSH, FTP, RDP, SMB, HTTP form/basic, bancos de dados e dezenas de outros protocolos, com controle de taxa para nao travar conta nem derrubar servico."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do Hydra

> Uso autorizado apenas. Tudo aqui vale somente dentro do escopo e das regras de
> engajamento carregados em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Testar credenciais contra um servico de rede que exponha login: SSH (22), FTP (21),
RDP (3389), SMB (445), HTTP form ou basic, MySQL (3306), PostgreSQL (5432), VNC, Telnet,
SMTP/POP3/IMAP e muitos outros, quando ha usuarios conhecidos e autorizacao explicita
para brute. Duas ressalvas de rota:
- Para SMB/AD, prefira o `nxc`: ele valida sem travar conta e ja enumera politica de
  senha. Reserve o Hydra para servicos onde o `nxc` nao chega.
- Quando o alvo e um formulario web, confirme antes se nao ha WAF, rate limit ou captcha
  no caminho (veja a skill `wafw00f`), porque qualquer um deles quebra o brute e gera
  ruido inutil.

`medusa` cobre praticamente os mesmos protocolos e serve de alternativa quando o Hydra
engasga com um modulo especifico.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host in-scope
  e o brute EXPLICITAMENTE autorizado por escrito (o risco de lockout e de DoS e real e
  recai sobre o cliente).
- `hydra` presente no sandbox. Confirme com `hydra -h` (lista modulos e sintaxe de cada um).
- Carregue a skill `wordlists` (os caminhos ja estao fixos na imagem; NAO monte lista do
  zero nem reextraia rockyou) e a skill `sandbox-ops` (rodar e parar o brute em background
  sem matar o proprio shell com `pkill -f`).
- Antes de brutar AD/Windows, cheque a politica de senha (`nxc ... --pass-pol`) para saber
  o limiar de lockout e dimensionar a lista.

## Procedimento
Sintaxe geral: `hydra [opcoes] -L users.txt -P pass.txt <protocolo>://<alvo>[:porta]` ou
`hydra [opcoes] <alvo> <modulo> [args-do-modulo]`.
```
hydra -L users.txt -P pass.txt ssh://<alvo> -t 4           # SSH, 4 threads (devagar)
hydra -l admin -P rockyou.txt ftp://<alvo> -f              # para no primeiro acerto deste host (-f)
hydra -L users.txt -P pass.txt <alvo> rdp -t 1             # RDP: uma thread (muito sensivel a lockout)
hydra -L users.txt -P pass.txt -s 2222 ssh://<alvo>        # porta nao padrao com -s
# HTTP POST form (ajuste o caminho, os campos e a string de falha):
hydra -L users.txt -P pass.txt <alvo> http-post-form \
  "/login:username=^USER^&password=^PASS^:F=inválid"
hydra -L users.txt -P pass.txt <alvo> http-get /admin      # HTTP Basic (GET)
hydra -l admin -P pass.txt <alvo> http-post-form \
  "/login:user=^USER^&pass=^PASS^:S=Location" -o hits.txt  # S= string de SUCESSO; salva em arquivo
# Alternativa:
medusa -h <alvo> -U users.txt -P pass.txt -M ssh -t 4
```
Flags que mais importam no Hydra:
- `-L <arq>` lista de usuarios, `-l <user>` usuario unico; `-P <arq>` lista de senhas,
  `-p <senha>` senha unica.
- `-t <n>` tarefas paralelas POR alvo (comece em 1 a 4); `-f` para no primeiro par valido
  daquele host, `-F` para globalmente ao primeiro acerto em qualquer host.
- `-s <porta>` define porta nao padrao; `-S` liga SSL/TLS no modulo.
- `-e nsr` testa tambem senha nula (n), senha igual ao login (s) e login invertido (r):
  cobertura barata de senhas obvias antes de queimar a wordlist.
- `-C <arq>` usa combos no formato `usuario:senha` por linha (em vez de produto -L x -P).
- `-o <arq>` grava os acertos em arquivo; `-u` itera usuarios por senha (bom contra lockout,
  testa uma senha em todos os usuarios antes de passar pra proxima).
- `-V`/`-vV` verboso (mostra cada par testado), `-w <seg>` timeout por resposta.

No `http-post-form` a sintaxe e `"caminho:corpo:condicao"`. A condicao e o ponto critico:
`F=<texto>` marca FALHA (o texto aparece quando o login falha) e `S=<texto>` marca SUCESSO.
Pegue a string observando uma tentativa real no proxy antes de disparar; condicao errada
gera falso positivo em massa ou nenhum acerto. Para formularios GET use `http-get-form`.

No medusa, os flags equivalentes sao `-h <host>` (ou `-H <arq>` para lista), `-u`/`-U`
(usuario/lista), `-p`/`-P` (senha/lista), `-M <modulo>`, `-t <threads>`, `-f`/`-F`,
`-n <porta>`, `-O <arq de saida>` e `-e ns`.

Regras de uso:
- Comece com POUCAS threads (`-t 1..4`) e liste a politica de senha antes: lockout e DoS
  sao os dois riscos que acabam com o engajamento.
- Use `-f` para parar ao achar; registre toda tentativa; pare na hora se o servico degradar.
- O alvo e senha reutilizada ou padrao, nao wordlist gigante as cegas num servico de
  producao. Credencial ja vazada do cliente, padrao do fabricante e combinacao obvia
  rendem mais que rockyou inteiro e fazem muito menos barulho.
- UMA raia por servico: NUNCA rode dois brute/spray contra o mesmo (host, porta, servico)
  ao mesmo tempo (nem o seu com o seu, nem o seu com o de outro agente). Anuncie a raia no
  mural do time e cheque se ja existe reivindicacao ativa ANTES de disparar; se houver,
  coordene (divida o espaco de usuarios/senhas) em vez de duplicar. Brute duplicado so
  dobra o risco de lockout e DoS, nao a velocidade.
- Em RDP e em qualquer servico com lockout agressivo, `-t 1` e a regra, e considere `-u`
  (uma senha por rodada em todos os usuarios) para espalhar as tentativas e ficar longe
  do limiar por conta.

## Evidência a capturar
- A linha de sucesso do Hydra (host, servico, usuario; sem imprimir a senha em claro no
  relatorio), o servico e a porta, o comando exato, a wordlist usada e o timestamp,
  tudo vinculado ao finding no grafo.
- Se possivel, a confirmacao independente do login (um `nxc`, `ssh`, ou request autenticado)
  provando que a credencial realmente abre acesso, nao so que o Hydra reportou acerto.

## Saída esperada
Credenciais validas por servico (ou a confirmacao de que nao ha senha fraca no escopo
testado, que tambem e um resultado valido pro relatorio), prontas para o proximo salto e
registradas no grafo.
