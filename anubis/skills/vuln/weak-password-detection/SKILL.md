---
name: weak-password-detection
description: Detecção de senha fraca, credential stuffing e teste de brute-force usando senhas comuns, credenciais geradas pelo sistema e ferramental de fuzzing HTTP / brute-force NSE
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/weak_password_detection.md
---

# Weak Password Detection / Credential Brute-Force

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Detecção de senha fraca, credential stuffing e teste de brute-force usando senhas comuns, credenciais geradas pelo sistema e ferramental de fuzzing HTTP / brute-force NSE

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Credenciais fracas ou default continuam entre as vulnerabilidades mais prevalentes e de maior impacto. Esta skill cobre a detecção sistemática de senhas fracas por meio de ataques de dicionário, credential stuffing, predição de senhas geradas pelo sistema e ferramental de brute-force.

### Superfície de ataque

- Portais de login (web, API, mobile, SSH, FTP, Telnet, RDP)
- Painéis admin, dashboards e interfaces de gestão
- Credenciais default ou hardcoded em aplicações e dispositivos
- Fluxos de auto-registro com políticas de senha fracas
- Fluxos de reset de senha que geram tokens ou senhas previsíveis
- Autenticação por API key e token com segredos fracos

### Reconhecimento

#### Identificar endpoints de autenticação

- Formulários de login padrão: `/login`, `/signin`, `/auth`, `/authenticate`, `/api/login`
- Painéis admin: `/admin`, `/administrator`, `/manage`, `/console`, `/cpanel`
- Auth de API: `/api/v1/token`, `/oauth/token`, `/api/auth`, `/graphql` (mutations de login)
- Portas de serviço: SSH (22), FTP (21), Telnet (23), SMB (445), RDP (3389), MySQL (3306), PostgreSQL (5432), Redis (6379), MongoDB (27017)
- Endpoints de login de app mobile e handlers de auth por deep-link

#### Determinar o mecanismo de autenticação

- Baseado em formulário (POST com campos username/password)
- Basic Authentication (Base64 `Authorization: Basic ...`)
- Bearer token / JWT (fluxo password grant)
- API key em header, query parameter ou body
- Autenticação multi-etapa (username primeiro, depois senha)
- Presença e tipo de CAPTCHA (reCAPTCHA, hCaptcha, baseado em imagem, matemático)
- Indicadores de rate limiting (respostas 429, mensagens de lockout, atrasos)

#### Enumerar usernames válidos

- Diferenciação de mensagem de erro: "Invalid username" vs "Invalid password"
- Checagens de disponibilidade de username na página de registro
- Fluxo de reset de senha: timing de resposta ou vazamento em mensagem
- Perfis públicos, respostas de API ou metadados expondo usernames
- Padrões comuns: `admin`, `administrator`, `root`, `user`, `test`, `guest`, `support`, `service`, `api`, `dev`, `ops`
- Derivação de formato de email a partir dos padrões do domínio da empresa

### Vulnerabilidades-chave

#### Políticas de senha fracas

- Sem requisito de tamanho mínimo ou complexidade
- Permite senhas comuns: `password`, `123456`, `qwerty`, `admin`, `letmein`
- Sem checagem contra bases de senhas vazadas (Have I Been Pwned)
- Armazenamento de senha case-insensitive
- Sem enforcement de histórico de senha
- Tamanho máximo excessivamente curto (indica texto claro ou hashing fraco)

#### Credenciais default e hardcoded

- Defaults de fornecedor: `admin/admin`, `admin/password`, `root/root`, `guest/guest`
- Frameworks de aplicação: `django/admin`, `tomcat/tomcat`, `weblogic/weblogic`
- Dispositivos IoT, roteadores, câmeras: defaults específicos do fabricante
- Defaults de banco: `postgres/postgres`, `sa/sa`, `root/(empty)`
- Defaults de cloud: metadata de instância AWS, service principals default do Azure
- Hardcoded em código-fonte, arquivos de configuração ou documentação

#### Credential stuffing

- Usuários reutilizam senhas entre serviços
- Listas de credenciais vazadas (COMB, Collection #1-5, etc.) permitem account takeover em massa
- Ausência de multi-factor authentication permite acesso direto com credenciais válidas
- Falta de detecção de vazamento ou de rotação forçada de senha após leaks conhecidos

#### Senhas geradas pelo sistema previsíveis

- Sequenciais ou baseadas em padrão: `Password1`, `Welcome2025!`, `CompanyName123`
- Geração baseada em tempo: senhas derivadas do timestamp de registro
- Aleatoriedade fraca: seeds de PRNG previsíveis em geradores de senha
- Tokens de reset que funcionam como senhas temporárias com expiração curta

#### Vulnerabilidades de brute-force

- Sem rate limiting em tentativas de login
- Lockout de conta ausente ou ineficaz (só client-side, facilmente burlado)
- Bloqueio por IP sem correlação com sessão/usuário (rotacione IPs via proxy)
- CAPTCHA burlável ou disparado apenas após tentativas excessivas
- Tentativas de login paralelas não rastreadas (race condition em contadores de tentativa)
- Mensagens de erro verbosas revelando usernames válidos

### Técnicas avançadas

#### Listas de senha direcionadas

- Gere wordlists customizadas a partir de:
  - Nome da empresa, nomes de produto e componentes do domínio
  - Localização geográfica, termos do setor
  - Padrões de estação + ano: `Summer2025!`, `Winter2026@`
  - Keyboard walks e variações de leet speak
  - Senhas vazadas anteriormente para o domínio alvo
- Faça scraping do site alvo para montar uma wordlist derivada do conteúdo (ex.: um pequeno crawler Python customizado que coleta palavras únicas)

#### Fluxos de credential stuffing

- Use bases de vazamento filtradas pelo domínio alvo ou domínios relacionados
- Teste pares email:senha onde o email corresponde ao domínio alvo
- Teste pares username:senha com derivações comuns de username
- Valide logins bem-sucedidos sem disparar MFA checando endpoints de sessão

#### Bypass de autenticação multi-etapa

- Enumeração de username → brute-force de senha na segunda etapa
- Session fixation entre etapas: manipule os identificadores de etapa
- Pule etapas acessando diretamente por URL os estágios posteriores
- Manipulação de resposta para burlar as checagens de verificação

#### Específico de API e mobile

- Mutations de login GraphQL: brute-force em lote via inputs em array
- APIs mobile costumam carecer de rate limiting em comparação com frontends web
- Fluxos JWT password grant: brute-force contra o endpoint `/token`
- OAuth2 password grant: teste `grant_type=password` com credenciais fracas

#### Brute-force em nível de serviço

- Endpoints de login HTTP: `ffuf` ou scripts customizados (ver Ferramental)
- SSH/FTP/SMB/Telnet e outros serviços: scripts NSE `*-brute` do `nmap`, ex.: `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com`
- Bancos (MySQL, PostgreSQL, MongoDB, Redis): credenciais fracas/default via o script NSE brute correspondente (`mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`) ou um script de client customizado
- Qualquer protocolo sem script pronto: Python customizado

### Ferramental

#### ffuf (primário para logins web)

- Brute-force de login com múltiplos usuários e senhas:
  `ffuf -w users.txt:USER -w passwords.txt:PASS -u https://target.com/login -X POST -d "username=USER&password=PASS" -fr "Invalid"`
- Body JSON / headers customizados via `-H` e um payload JSON em `-d`
- Filtre por tamanho de resposta, status code ou regex para identificar sucessos

#### nmap NSE (brute-force de serviço)

- Scripts `*-brute` cobrem muitos serviços não-HTTP:
  `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com`
- Scripts disponíveis incluem `ssh-brute`, `ftp-brute`, `smb-brute`, `telnet-brute`, `mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`, `http-form-brute`.

#### Scripts Python customizados

- Use `requests` com threading para brute-force de API em alta velocidade
- Implemente jitter e rotação de proxy para evadir rate limiting
- Faça parse dinâmico de tokens CSRF entre requisições

#### Wordlists

Nenhuma wordlist de senhas vem no sandbox por padrão - baixe o que precisar em `/home/pentester/tools/wordlists` em tempo de execução:
- Senhas comuns (ex.: `rockyou.txt`) a partir da fonte upstream
- SecLists `Passwords/` e `Passwords/Default-Credentials/` (defaults de fornecedor) em https://github.com/danielmiessler/SecLists
- Listas customizadas a partir de scraping específico do alvo
- Subconjuntos de compilações de vazamento filtrados por relevância ao alvo

### Validação

1. Confirme o login bem-sucedido com as credenciais capturadas (session token, cookie ou JWT)
2. Verifique o nível de acesso da conta: privilégios de admin vs usuário
3. Cheque se o MFA é aplicado após o login ou se pode ser burlado
4. Teste o reuso de credencial em outros endpoints ou serviços
5. Documente as fraquezas de política de senha que permitiram a quebra
6. Verifique se as mesmas credenciais funcionam em staging, dev ou domínios relacionados

### Falsos positivos

- Honey accounts ou respostas de honeypot desenhadas para enganar atacantes
- Lockouts temporários que se resolvem rápido (distinga de bans permanentes)
- Mensagens de erro diferentes que não indicam de fato enumeração de username válido
- CAPTCHA ou bloqueio de WAF que aparece como login falho
- Rate limiting que retorna 429 em vez de 401 (ajuste o timing)

### Impacto

- Account takeover completo para os usuários afetados
- Acesso administrativo levando a comprometimento total do sistema
- Movimento lateral via credenciais reutilizadas entre serviços
- Exfiltração de dados, escalada de privilégio e persistência
- Dano reputacional e violações de compliance (GDPR, PCI-DSS)

### Dicas de campo

1. Sempre comece por credenciais default e listas específicas de fornecedor antes do brute-force amplo
2. Enumere usernames primeiro; brute-force de senha sem usuários válidos é ineficiente
3. Use wordlists pequenas e direcionadas antes de listas massivas como rockyou.txt
4. Monitore rate limiting e adapte os atrasos; brute-force agressivo causa ban de IP e alertas
5. Teste password spraying (uma senha, muitos usuários) antes do brute-force direcionado
6. Cheque limites de sessão concorrente; logins bem-sucedidos podem derrubar usuários legítimos
7. Batching GraphQL pode testar múltiplas credenciais em uma única requisição, burlando limites por requisição
8. Documente a política de senha e recomende padrões mínimos (tamanho, complexidade, checagem de vazamento)
9. Para logins web prefira `ffuf`; para outros serviços use scripts NSE `*-brute` do `nmap` ou scripts customizados com lógica equivalente
10. Combine com teste de MFA: senhas fracas somadas à ausência de MFA é um achado crítico

### Resumo

Detecção de senha fraca exige enumeração sistemática das superfícies de autenticação, escolha inteligente de wordlist e execução cuidadosa do brute-force. O maior impacto costuma vir de credenciais default, password spraying e credential stuffing, não de brute-force exaustivo. Sempre valide os achados com logins confirmados e avalie o escopo completo do comprometimento da conta.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
