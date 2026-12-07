---
name: weak-password-detection
description: Deteccao de senha fraca, credential stuffing e brute-force de credencial - enumeracao de usuario, default/hardcoded, password spraying, predicao de senha gerada pelo sistema e ferramental de fuzzing HTTP e NSE com controle de rate limit
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Weak Password Detection / Credential Brute-Force

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use contra qualquer superfície de autenticação no escopo: login web/API/mobile, SSH, FTP,
RDP, painel admin, banco exposto. Credencial default ou fraca segue entre as falhas mais
comuns e de maior impacto, e o retorno mora em três coisas, nessa ordem: credencial default,
password spraying e credential stuffing. Brute-force exaustivo é o último recurso, barulhento
e lento, quase sempre inútil contra alvo com qualquer controle. A regra de ouro: menos
tentativas por conta, mais contas por tentativa. É assim que você não derruba lockout nem
acende SOC.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). Spraying e
  stuffing são de alto risco de bloqueio: comece devagar e meça a resposta antes de abrir.

## Procedimento
A ordem que economiza tempo e ruído: enumere usuário válido primeiro, teste credencial
default e lista de fornecedor, depois password spraying (uma senha, muitos usuários) e só no
fim brute-force direcionado. Monitore rate limit e adapte o atraso, porque ataque agressivo
gera ban de IP, lockout de conta e alerta. Password spraying quer uma senha por rodada
(`Welcome1!`, `Empresa@2026`, `Senha123`) contra toda a lista de usuários, com janela de
espera entre rodadas maior que a janela de lockout do alvo - assim a conta nunca acumula
tentativas suficientes para travar.

### Superfície

Portal de login (web, API, mobile, SSH, FTP, Telnet, RDP), painel admin e interface de
gestão, credencial default ou hardcoded em app e dispositivo, auto-registro com política
fraca, fluxo de reset que gera token/senha previsível, e autenticação por API key/token com
segredo fraco.

### Reconhecimento

Localize os endpoints de auth: `/login`, `/signin`, `/auth`, `/api/login`; painel admin
(`/admin`, `/console`, `/cpanel`); auth de API (`/oauth/token`, `/graphql` com mutation de
login); e porta de serviço (SSH 22, FTP 21, SMB 445, RDP 3389, MySQL 3306, PostgreSQL 5432,
Redis 6379, MongoDB 27017, VNC 5900, LDAP 389).

Determine o mecanismo: formulário POST, Basic (`Authorization: Basic`), Bearer/JWT (password
grant), API key em header/query/body, fluxo multi-etapa (usuário e depois senha), tipo de
CAPTCHA e indicador de rate limit (429, lockout, atraso). Entenda também se há token CSRF,
nonce ou cookie de sessão que precisa ser carregado entre requests, porque isso define se
você vai de `ffuf` simples ou de script custom.

Enumere usuário válido por diferença de mensagem de erro ("Invalid username" vs "Invalid
password"), checagem de disponibilidade no registro, timing de resposta (hash computado só
para usuário existente vaza por tempo), vazamento no fluxo de reset ("enviamos um e-mail"
só quando a conta existe), perfil público e padrão comum (`admin`, `root`, `test`, `guest`,
`support`, `service`, `administrator`), além de deduzir o formato de e-mail pelo domínio da
empresa (`primeiro.ultimo@`, `pultimo@`, `primeiro@`).

### Classes de fraqueza

**Política de senha.** Sem mínimo de tamanho ou complexidade, aceita senha comum
(`password`, `123456`, `qwerty`), sem checagem contra base vazada (HIBP), armazenamento
case-insensitive, sem histórico, ou tamanho máximo curto demais (indica texto claro ou hash
fraco, e às vezes trunca a senha antes de comparar).

**Default e hardcoded.** Default de fornecedor (`admin/admin`, `root/root`, `guest/guest`),
de framework (`tomcat/tomcat`, `jenkins`, `kibana`), de dispositivo IoT/roteador/câmera, de
banco (`postgres/postgres`, `sa` vazio, `root` vazio no MySQL, Redis sem senha), e segredo
hardcoded em fonte, config, Dockerfile, variável de ambiente ou doc.

**Credential stuffing.** Reuso de senha entre serviços, lista vazada (COMB, Collection
#1-5) permitindo takeover em massa, ausência de MFA e falta de rotação forçada após leak
conhecido. Filtre a base de vazamento pelo domínio alvo antes de disparar.

**Senha gerada previsível.** Baseada em padrão (`Password1`, `Welcome2026!`,
`CompanyName123`), derivada de timestamp de registro, PRNG com seed fraco, ou token de reset
que funciona como senha temporária e segue um formato estreito.

**Brute-force.** Sem rate limit no login, lockout ausente ou só client-side, bloqueio por IP
sem correlação com sessão/usuário (rotacione IP via proxy), CAPTCHA burlável, race condition
no contador de tentativa (dispare em paralelo para pré-lockout), e mensagem verbosa revelando
usuário válido.

### Técnicas avançadas

Monte wordlist custom a partir de nome da empresa, produto, domínio, localização, termo do
setor, padrão estação+ano (`Verao2026!`, `Summer2026!`), keyboard walk (`qwerty`,
`1qaz2wsx`), leet (`P@ssw0rd`) e senha já vazada do domínio; faça scraping do site e gere
wordlist derivada do conteúdo com `cewl`, e mutacione com regra de `hashcat`/`john`
(`-r best64.rule`) ou com `maskprocessor` para o padrão específico. No stuffing, filtre a
base de vazamento pelo domínio alvo e valide o login sem disparar MFA checando um endpoint de
sessão depois do primeiro fator. No multi-etapa, enumere usuário na primeira etapa e
brute-force de senha na segunda, teste session fixation entre etapas e tente pular estágio
por URL direta. Em API/mobile: mutation de login GraphQL em lote (alias/batching para muitas
tentativas numa request), APIs mobile que costumam não ter rate limit, e
`grant_type=password` no OAuth2 com credencial fraca.

### Ferramental

**ffuf** (primário para login web):
```
ffuf -w users.txt:USER -w passwords.txt:PASS -u https://target.com/login -X POST \
  -d "username=USER&password=PASS" -H "Content-Type: application/x-www-form-urlencoded" \
  -fr "Invalid" -rate 10
```
Body JSON e header custom via `-H`; filtre por tamanho (`-fs`), status (`-fc`) ou regex
(`-fr`) para achar o sucesso. Use `-mode clusterbomb` para spraying controlado e `-rate`/
`-p` (delay) para respeitar o limite.

**hydra** (clássico multi-protocolo):
```
hydra -L users.txt -p 'Welcome2026!' ssh://target.com -t 4 -W 5
hydra -l admin -P pass.txt target.com http-post-form \
  "/login:user=^USER^&pass=^PASS^:Invalid credentials"
```

**nmap NSE** (brute-force de serviço): scripts `*-brute` cobrem muito serviço não-HTTP -
```
nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com
```
Disponíveis: `ssh-brute`, `ftp-brute`, `smb-brute`, `telnet-brute`, `mysql-brute`,
`pgsql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`, `http-form-brute`,
`rdp-ntlm-info`, `vnc-brute`, `ldap-brute`.

**Python custom:** `requests`/`httpx` com threading para API, jitter e rotação de proxy
contra rate limit, parse dinâmico de token CSRF entre requests, e detecção de sucesso por
diferença de status/tamanho/redirect em vez de string fixa.

**Wordlists.** Nenhuma vem no sandbox por padrão; baixe em
`/home/pentester/tools/wordlists` em runtime: senha comum (`rockyou.txt`), SecLists
`Passwords/` e `Passwords/Default-Credentials/`
(https://github.com/danielmiessler/SecLists), listas custom e subconjunto de vazamento
filtrado por relevância de domínio. `default-passwords` do NSE e `DefaultCreds-cheat-sheet`
cobrem default de fornecedor.

### Validação

1. Login confirmado com a credencial capturada (session token, cookie ou JWT real).
2. Nível de acesso da conta verificado (admin vs usuário).
3. MFA aplicado após login, ou comprovadamente burlável.
4. Reuso da credencial testado em outro endpoint/serviço.
5. As fraquezas de política que permitiram a quebra documentadas.
6. Mesma credencial testada em staging, dev e domínio relacionado, quando in-scope.

### Falsos positivos

- Honey account ou resposta de honeypot desenhada para enganar.
- Lockout temporário que se resolve rápido (distinga de ban permanente).
- Mensagem de erro diferente que não indica de fato enumeração de usuário válido.
- CAPTCHA ou bloqueio de WAF aparecendo como login falho.
- Rate limit que devolve 429 em vez de 401 (ajuste o timing e reavalie).

### Impacto

Account takeover completo, acesso administrativo até comprometimento total, movimento lateral
por credencial reutilizada, exfiltração de dado, escalada e persistência, além de dano
reputacional e violação de compliance (GDPR, PCI-DSS, LGPD). Senha fraca somada a ausência de
MFA é achado crítico.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (sessão autenticada, nível de acesso, dado
  acessível, reuso de credencial).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS,
classificação OWASP e evidência vinculada.
