---
name: wordlists
description: "Mapa fixo das wordlists ja presentes no sandbox (SecLists, rockyou ja extraido, BR) e como usa-las com ffuf, hydra, nxc, kerbrute, john e hashcat. Carregue ANTES de montar qualquer lista ou extrair rockyou: os caminhos sao fixos, nao os procure nem reextraia."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Wordlists do sandbox (mapa fixo)

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sempre que for precisar de uma wordlist: brute/spray de credencial, content
discovery (dir/arquivo/vhost), fuzzing de parametro, enumeracao de DNS,
enumeracao/spray de usuario, ou crack offline de hash. Carregue esta skill ANTES
de rodar `ls` procurando wordlist ou de extrair rockyou: os caminhos abaixo sao
fixos na imagem do sandbox. Nao gaste comando cacando, nao reextraia nada.

## Pré-requisitos / escopo
- Sandbox ativo. As wordlists ja vem na imagem: nada para baixar, clonar ou extrair.
- Para brute de rede, carregue tambem `hydra` (taxa/lockout) e `sandbox-ops` (rodar
  e parar o job em background sem matar o proprio shell).

## Procedimento

### Mapa fixo (caminhos reais, ja na imagem)
Base das listas: **`/usr/share/seclists`** (SecLists, checkout enxuto).

Credenciais:
- rockyou COMPLETA, **ja extraida** (~14M linhas): `/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt`
  - NAO reextraia, NAO rode `tar`/`gunzip` nela: o .txt ja esta pronto.
- rockyou PRIORIZADA (fatias crescentes, da menor/mais provavel a maior):
  `/usr/share/seclists/Passwords/Leaked-Databases/rockyou-05.txt` ... `rockyou-75.txt`.
  Para spray rapido comece pela menor que cabe no budget (ex.: `rockyou-20.txt`).
- senhas default: `/usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt`
- usuarios (curta): `/usr/share/seclists/Usernames/top-usernames-shortlist.txt`
- nomes (ampla): `/usr/share/seclists/Usernames/Names/names.txt`
- listas BR (senhas/usuarios): `/usr/share/wordlists/sambatu/`

Descoberta/web:
- dirs/arquivos (curta): `/usr/share/seclists/Discovery/Web-Content/common.txt`
- dirs (media): `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
- subdominios DNS: `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt`

Avisos (erros comuns que custam comando a toa):
- NAO existe `/usr/share/wordlists/rockyou.txt` nem `/usr/share/dirb`: rockyou mora
  sob `seclists/Passwords/Leaked-Databases/`. Em `/usr/share/wordlists` so ha `sambatu`.
- O checkout do SecLists e enxuto: so `Discovery/{DNS,Web-Content}`, `Passwords`,
  `Usernames`. Se um arquivo especifico faltar, use um dos listados acima; nao saia
  procurando outro caminho.
- Precisou confirmar um path? `ls /usr/share/seclists/<pasta>` resolve em 1 comando.

### Ferramentas e receitas
```
# content discovery / fuzzing (ffuf)
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt:FUZZ -u http://<alvo>/FUZZ -mc 200,204,301,302,401,403

# SMB/AD: valida sem travar conta (cheque a policy antes)
nxc smb <alvo> --pass-pol                                  # lockout threshold primeiro
nxc smb <alvo> -u users.txt -p /usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt --continue-on-success

# Kerberos: enum de usuario (sem pre-auth gasto) e spray 1-senha
kerbrute userenum -d <dominio> --dc <ip> /usr/share/seclists/Usernames/top-usernames-shortlist.txt
kerbrute passwordspray -d <dominio> --dc <ip> users.txt '<UmaSenhaSo>'

# crack OFFLINE de hash capturado (john / hashcat)
john --wordlist=/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt hash.txt
hashcat -m <modo> -a 0 hash.txt /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt
```

### Regras
- Priorize: senha provavel/padrao e a fatia `rockyou-NN` pequena ANTES da rockyou
  completa. Rockyou inteira as cegas num servico online e lento e barulhento.
- Spray de uma senha por muitos usuarios (password spray) antes de muitas senhas
  por um usuario: reduz risco de lockout.
- Brute online respeita taxa e lockout (ver `hydra`); crack pesado e offline
  (`john`/`hashcat`) sobre hash que voce ja capturou.

## Evidência a capturar
Qual wordlist (caminho e tamanho) foi usada em cada tentativa, o servico/porta e o
resultado (credencial valida ou cobertura sem acerto), vinculado ao finding.

## Saída esperada
Credencial valida, recurso descoberto ou hash quebrado, com a lista e o parametro
usados registrados no grafo - sem ter gasto tempo procurando ou reextraindo wordlist.
