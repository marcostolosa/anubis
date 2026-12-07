---
name: wordlists
description: "Mapa fixo das wordlists que ja existem no sandbox (SecLists, rockyou ja extraido, listas BR) e como usa-las com ffuf, hydra, nxc, kerbrute, john e hashcat. Carregue ANTES de montar qualquer lista ou extrair rockyou: os caminhos sao fixos, nao procure nem reextraia."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Wordlists do sandbox (mapa fixo)

> Uso autorizado apenas. O que está aqui só vale dentro do escopo/RoE carregados
> em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Toda vez que você for precisar de wordlist: brute/spray de credencial, content
discovery (diretório/arquivo/vhost), fuzzing de parâmetro, enumeração de DNS,
enumeração/spray de usuário, ou crack offline de hash. Carregue esta skill ANTES
de rodar `ls` atrás de wordlist ou de extrair rockyou: os caminhos abaixo são
fixos na imagem do sandbox. Não gaste comando caçando, não reextraia nada, não
clone SecLists de novo. Procurar o que já está no lugar certo custa tempo e
budget à toa.

## Pré-requisitos / escopo
- Sandbox de pé. As wordlists já vêm na imagem: nada para baixar, clonar ou
  extrair.
- Para brute de rede, carregue também `hydra` (taxa e lockout) e `sandbox-ops`
  (subir e parar o job em background sem derrubar o próprio shell).
- Autorização para a técnica: brute e spray são barulhentos e podem travar conta.
  Confira a policy de lockout do alvo antes de disparar, e respeite o RoE.

## Procedimento

### Mapa fixo (caminhos reais, já na imagem)
Base das listas: **`/usr/share/seclists`** (SecLists, checkout enxuto).

Credenciais:
- rockyou COMPLETA, **já extraída** (~14M linhas): `/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt`
  - NÃO reextraia, NÃO rode `tar`/`gunzip` nela: o .txt já está pronto para uso.
- rockyou PRIORIZADA (fatias crescentes, da menor/mais provável à maior):
  `/usr/share/seclists/Passwords/Leaked-Databases/rockyou-05.txt` ... `rockyou-75.txt`.
  Para spray rápido, comece pela menor que cabe no budget (ex.: `rockyou-20.txt`).
  O número é o percentil: `rockyou-05.txt` traz as senhas mais prováveis, ideal
  para a primeira passada; só suba para fatia maior se a pequena não acertar.
- senhas default: `/usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt`
- usuários (curta): `/usr/share/seclists/Usernames/top-usernames-shortlist.txt`
- nomes (ampla): `/usr/share/seclists/Usernames/Names/names.txt`
- listas BR (senhas/usuários): `/usr/share/wordlists/sambatu/`
  - úteis quando o alvo é brasileiro: senha em português, padrão local de nome e
    de usuário que a rockyou (inglês) não cobre bem.

Descoberta/web:
- diretórios/arquivos (curta): `/usr/share/seclists/Discovery/Web-Content/common.txt`
- diretórios (média): `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
- subdomínios DNS: `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt`

Dica de escolha para web: comece pela `common.txt` (rápida, pega o óbvio) e só
suba para a `raft-medium-directories.txt` se a superfície justificar; a raft é bem
maior e demora. Para arquivo por extensão (ex.: `.php`, `.bak`), combine a lista
de diretórios com a flag de extensão da ferramenta (`-e` no ffuf), não procure uma
lista pronta de cada extensão.

Avisos (erro comum que custa comando à toa):
- NÃO existe `/usr/share/wordlists/rockyou.txt` nem `/usr/share/dirb`: a rockyou
  mora em `seclists/Passwords/Leaked-Databases/`. Em `/usr/share/wordlists` só há
  `sambatu`.
- O checkout do SecLists é enxuto: só `Discovery/{DNS,Web-Content}`, `Passwords` e
  `Usernames`. Se um arquivo específico faltar, use um dos listados acima; não
  saia procurando outro caminho nem clone a árvore completa.
- Precisou confirmar um path? `ls /usr/share/seclists/<pasta>` resolve em 1
  comando, em vez de várias tentativas às cegas.

### Ferramentas e receitas
```
# content discovery / fuzzing (ffuf)
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt:FUZZ -u http://<alvo>/FUZZ -mc 200,204,301,302,401,403

# SMB/AD: valida sem travar conta (cheque a policy antes)
nxc smb <alvo> --pass-pol                                  # lockout threshold primeiro
nxc smb <alvo> -u users.txt -p /usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt --continue-on-success

# Kerberos: enum de usuário (sem gastar pre-auth) e spray de 1 senha
kerbrute userenum -d <dominio> --dc <ip> /usr/share/seclists/Usernames/top-usernames-shortlist.txt
kerbrute passwordspray -d <dominio> --dc <ip> users.txt '<UmaSenhaSo>'

# crack OFFLINE de hash capturado (john / hashcat)
john --wordlist=/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt hash.txt
hashcat -m <modo> -a 0 hash.txt /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt
```

Notas por ferramenta, sintaxe real:
- **ffuf**: `FUZZ` é o marcador de posição; a wordlist vem como `<path>:FUZZ`. Use
  `-mc` para filtrar por código de status, `-fc`/`-fs`/`-fw` para esconder
  resposta de falso positivo (código, tamanho ou número de palavras fixos), `-e`
  para extensões e `-recursion` com cuidado (explode o número de requisições).
  Para vhost, faça o FUZZ no header Host (`-H "Host: FUZZ.<alvo>"`) em vez de na
  URL.
- **nxc (NetExec)**: `--pass-pol` SEMPRE antes de qualquer spray, para ler o
  lockout threshold e não travar contas. `--continue-on-success` segue depois do
  primeiro acerto, útil para mapear reutilização de senha. Em `-u`/`-p`, arquivo
  ou valor único funcionam igual.
- **kerbrute**: `userenum` enumera usuário válido sem gastar tentativa de senha
  (não conta para lockout), então rode-o primeiro para montar a `users.txt` real;
  só então o `passwordspray`, uma senha por vez, contra a lista enxuta.
- **john / hashcat**: offline, sobre hash que você já capturou. No hashcat, o `-m`
  é o modo do tipo de hash (confira o número na doc do hashcat para o seu hash);
  `-a 0` é o ataque por wordlist. Para quebrar mais, encadeie uma regra
  (`--rules` no john, `-r <arquivo.rule>` no hashcat) em vez de só trocar de lista.

### Regras
- Priorize: senha provável/padrão e a fatia `rockyou-NN` pequena ANTES da rockyou
  completa. Rockyou inteira às cegas num serviço online é lento e barulhento, e
  trava conta sem necessidade.
- Spray de uma senha por muitos usuários (password spray) antes de muitas senhas
  por um usuário: reduz o risco de lockout, porque cada conta recebe poucas
  tentativas.
- Brute online respeita taxa e lockout (ver `hydra`); crack pesado é offline
  (`john`/`hashcat`) sobre hash já capturado. Nunca jogue a rockyou completa num
  endpoint de login remoto: isso é DoS acidental e denuncia o ataque.
- Registre qual lista e qual parâmetro você usou em cada tentativa; sem isso, você
  repete a mesma passada sem perceber e não sabe o que já cobriu.

## Evidência a capturar
Qual wordlist (caminho e tamanho) foi usada em cada tentativa, o serviço/porta e o
resultado (credencial válida ou cobertura sem acerto), vinculado ao finding. Para
crack offline, registre também o tipo/modo de hash e, quando houver, a regra
aplicada.

## Saída esperada
Credencial válida, recurso descoberto ou hash quebrado, com a lista e o parâmetro
usados registrados no grafo - sem ter gasto tempo procurando ou reextraindo
wordlist, e sem ter travado conta por spray mal dimensionado.
