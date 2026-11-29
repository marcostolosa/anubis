---
name: weak-password-detection
description: Deteccao de senha fraca, credential stuffing e brute-force de credencial com wordlist direcionada, predicao de senha gerada pelo sistema e ferramental de fuzzing HTTP e NSE
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Weak Password Detection / Credential Brute-Force

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Contra qualquer superficie de autenticacao no escopo: login web/API/mobile, SSH/FTP/RDP, painel admin, banco exposto. Credencial default ou fraca segue entre as falhas mais comuns e de maior impacto, e o maior retorno vem de default, password spraying e credential stuffing - nao de brute-force exaustivo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A ordem que economiza tempo e ruido: enumere usuarios validos primeiro, teste credencial default e lista de fornecedor, depois password spraying (uma senha, muitos usuarios) e so no fim brute-force direcionado. Monitore rate limit e adapte o atraso, porque ataque agressivo gera ban de IP e alerta.

### Superficie

Portal de login (web, API, mobile, SSH, FTP, Telnet, RDP), painel admin e interface de gestao, credencial default ou hardcoded em app e dispositivo, auto-registro com politica fraca, fluxo de reset que gera token/senha previsivel, e autenticacao por API key/token com segredo fraco.

### Reconhecimento

Localize os endpoints de auth: `/login`, `/signin`, `/auth`, `/api/login`; painel admin (`/admin`, `/console`, `/cpanel`); auth de API (`/oauth/token`, `/graphql` com mutation de login); e porta de servico (SSH 22, FTP 21, SMB 445, RDP 3389, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017).

Determine o mecanismo: formulario POST, Basic (`Authorization: Basic`), Bearer/JWT (password grant), API key em header/query/body, fluxo multi-etapa (usuario e depois senha), tipo de CAPTCHA e indicadores de rate limit (429, lockout, atraso).

Enumere usuario valido por diferenca de mensagem de erro ("Invalid username" vs "Invalid password"), checagem de disponibilidade no registro, timing ou vazamento no reset, perfil publico e padroes comuns (`admin`, `root`, `test`, `guest`, `support`, `service`), alem de deduzir o formato de email pelo dominio da empresa.

### Classes de fraqueza

**Politica de senha.** Sem minimo de tamanho ou complexidade, aceita senha comum (`password`, `123456`, `qwerty`), sem checagem contra base vazada (HIBP), armazenamento case-insensitive, sem historico, ou tamanho maximo curto demais (indica texto claro ou hash fraco).

**Default e hardcoded.** Default de fornecedor (`admin/admin`, `root/root`, `guest/guest`), de framework (`tomcat/tomcat`), de dispositivo IoT/roteador/camera, de banco (`postgres/postgres`, `sa/sa`, `root` vazio), e segredo hardcoded em fonte, config ou doc.

**Credential stuffing.** Reuso de senha entre servicos, lista vazada (COMB, Collection #1-5) permitindo takeover em massa, ausencia de MFA e falta de rotacao forcada apos leak conhecido.

**Senha gerada previsivel.** Baseada em padrao (`Password1`, `Welcome2025!`, `CompanyName123`), derivada de timestamp de registro, PRNG com seed fraco, ou token de reset que funciona como senha temporaria.

**Brute-force.** Sem rate limit no login, lockout ausente ou so client-side, bloqueio por IP sem correlacao com sessao/usuario (rotacione IP via proxy), CAPTCHA burlavel, race condition em contador de tentativa, e mensagem verbosa revelando usuario valido.

### Tecnicas avancadas

Monte wordlist custom a partir de nome da empresa, produto, dominio, localizacao, termo do setor, padrao estacao+ano (`Summer2025!`), keyboard walk, leet e senha ja vazada do dominio; faca scraping do site para wordlist derivada de conteudo. No stuffing, filtre a base de vazamento pelo dominio alvo e valide login sem disparar MFA checando endpoint de sessao. No multi-etapa, enumere usuario na primeira etapa e brute-force de senha na segunda, teste session fixation entre etapas e tente pular estagio por URL direta. Em API/mobile: mutation de login GraphQL em lote, APIs mobile que costumam nao ter rate limit, e `grant_type=password` no OAuth2 com credencial fraca.

### Ferramental

**ffuf** (primario para login web):
```
ffuf -w users.txt:USER -w passwords.txt:PASS -u https://target.com/login -X POST -d "username=USER&password=PASS" -fr "Invalid"
```
Body JSON e header custom via `-H`; filtre por tamanho, status ou regex para achar o sucesso.

**nmap NSE** (brute-force de servico): scripts `*-brute` cobrem muito servico nao-HTTP -
```
nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com
```
Disponiveis: `ssh-brute`, `ftp-brute`, `smb-brute`, `telnet-brute`, `mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`, `http-form-brute`.

**Python custom:** `requests` com threading para API, jitter e rotacao de proxy contra rate limit, parse dinamico de token CSRF entre requests.

**Wordlists.** Nenhuma vem no sandbox por padrao; baixe em `/home/pentester/tools/wordlists` em runtime: senha comum (`rockyou.txt`), SecLists `Passwords/` e `Passwords/Default-Credentials/` (https://github.com/danielmiessler/SecLists), listas custom e subconjunto de vazamento filtrado por relevancia.

### Validacao

1. Login confirmado com a credencial capturada (session token, cookie ou JWT).
2. Nivel de acesso da conta verificado (admin vs usuario).
3. MFA aplicado apos login, ou burlavel.
4. Reuso da credencial em outro endpoint/servico testado.
5. As fraquezas de politica que permitiram a quebra documentadas.
6. Mesma credencial testada em staging, dev e dominio relacionado.

### Falsos positivos

- Honey account ou resposta de honeypot desenhada para enganar.
- Lockout temporario que se resolve rapido (distinga de ban permanente).
- Mensagem de erro diferente que nao indica de fato enumeracao de usuario valido.
- CAPTCHA ou bloqueio de WAF aparecendo como login falho.
- Rate limit que devolve 429 em vez de 401 (ajuste o timing).

### Impacto

Account takeover completo, acesso administrativo ate comprometimento total, movimento lateral por credencial reutilizada, exfiltracao de dado, escalada e persistencia, alem de dano reputacional e violacao de compliance (GDPR, PCI-DSS). Senha fraca somada a ausencia de MFA e achado critico.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
