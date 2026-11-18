---
name: argument-injection
description: Teste de injeção de argumento em comando sem shell entre builders de argv e parsers de CLI, incluindo contrabando de opção, parsing de response/config-file, reparse de fronteira de argumento e transformações Best-Fit de Unicode para ANSI no Windows
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/argument_injection.md
---

# Argument Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de injeção de argumento em comando sem shell entre builders de argv e parsers de CLI, incluindo contrabando de opção, parsing de response/config-file, reparse de fronteira de argumento e transformações Best-Fit de Unicode para ANSI no Windows

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill quando dados influenciados pelo atacante chegam a um programa de linha de comando confiável, mesmo sem shell envolvido. A questão de segurança é se a entrada altera o **conjunto de opções, os operandos, a configuração, o subcomando ou o estado do parser downstream** do programa.

Carregue `rce` quando um shell faz o parsing da string de comando. Carregue `semantic_confusion` quando validação e o consumidor final (CLI/filesystem/configuração) veem representações diferentes.

### Modele toda fronteira de parser

Monte a cadeia real de transformação:

```text
request value
  -> application validation
  -> argv builder or command-line string serializer
  -> OS/process creation API
  -> runtime argv construction
  -> target option parser
  -> response/config/auth file parser, URL parser, or subcommand
```

Não trate todas as APIs de processo da mesma forma:

- POSIX `execve(path, argv, envp)` e APIs de subprocess em forma de lista preservam as fronteiras entre elementos do array. Espaço em branco dentro de um elemento não cria outro argumento.
- Formas de shell/string introduzem tokenização de shell antes de o programa alvo ver `argv`.
- A criação de processo no Windows normalmente serializa um array de argumentos em uma única string de linha de comando e deixa o runtime filho fazer o parse de volta. As regras de quoting diferem entre CRTs e aplicações.
- Alguns programas reparseiam deliberadamente um argumento como response file, arquivo de configuração, URL, expressão, template ou linguagem de comando aninhada.

Registre a API exata, plataforma, runtime, binário/versão alvo, parser de opções e o `argv` final observado pelo filho.

### Primitiva 1: injeção de opção e subcomando

Um valor controlado pelo atacante colocado onde se espera um operando pode ser interpretado como opção quando começa com um prefixo de opção:

```text
intended: ["tool", USER_VALUE]
supplied: USER_VALUE = "--output=/controlled/path"
actual:   tool parses an output option instead of an operand
```

Inventarie classes de opção relevantes para segurança em vez de memorizar um payload:

- caminhos de output, upload, extração, log, cache, plugin, template ou configuração
- esquemas de URL alternativos, proxies, certificados, credenciais e arquivos de autenticação
- hooks, helpers, filtros, interpretadores, programas externos ou bibliotecas dinâmicas
- overrides de config, definições de ambiente, diretórios de trabalho e search paths
- subcomandos que expõem recursos administrativos, de import/export, restore, diagnóstico ou execução

Verifique se o alvo suporta `--` como marcador de fim de opções e se a aplicação o coloca antes do operando não confiável. Não assuma que toda CLI honra `--`, nem que ele se aplica depois que um subcomando troca para um segundo parser.

### Primitiva 2: breakout de fronteira de argumento

Exige um componente que reparseie ou reconstrua argumentos. Fronteiras candidatas incluem:

- construção de shell ou de string de comando
- mismatches de quoting/escaping no Windows entre runtimes pai e filho
- launchers customizados sensíveis a newline, NUL, delimitador ou aspas
- wrappers que juntam um array e depois o dividem
- mapeamentos CGI/interpretador que transformam dados de requisição em opções de linha de comando

Distinga estes desfechos:

```text
["tool", "user --flag"]       # one argv element; no split by execve
["tool", "user", "--flag"]  # extra argv element reached the target
["tool", "@args.txt"]        # one element, then reparsed by the target
```

Logs costumam renderizar arrays como strings e podem sugerir falsamente uma divisão. Capture os argumentos reais do filho via instrumentação no código, processo wrapper, debugger, trace de auditoria, `/proc/<pid>/cmdline` ou o equivalente da plataforma.

### Primitiva 3: arquivos de response, configuração e autenticação

Muitos programas confiáveis consomem uma segunda linguagem depois do parsing de argv:

- sintaxe `@response-file` usada por compiladores, linkers, ferramental da JVM e launchers customizados
- `--config`, `-K`, arquivos de credenciais/auth, arquivos de include e caminhos rc/profile
- arquivos chave/valor delimitados por newline gerados a partir de campos controlados pelo atacante
- conteúdos de arquivo onde caracteres de controle criam uma nova diretiva, identidade, host ou opção

Trace tanto a influência do atacante sobre o **caminho do arquivo** quanto sobre o **conteúdo do arquivo**. Quoting de shell correto não protege um arquivo que depois é tokenizado por uma gramática diferente. Registre comportamento de chave duplicada, regras de newline, comentários, escaping, diretivas de include e precedência de primeiro/último valor.

### Best-Fit de Unicode para ANSI no Windows

No Windows, APIs de caractere narrow e caminhos de startup da CRT podem converter dados de linha de comando, ambiente ou filesystem em Unicode para uma code page ANSI. Mapeamentos Best-Fit podem introduzir caracteres ASCII depois de uma validação anterior.

Fronteiras relevantes incluem:

- `GetCommandLineA` ou um caminho de startup narrow `main(int, char **)`
- `GetEnvironmentVariableA`, `GetCurrentDirectoryA` e APIs de filesystem narrow
- transições de framework ou extensão nativa de strings UTF-16 para uma code page ANSI

`CommandLineToArgvW` é o parser de linha de comando documentado do Windows; não existe `CommandLineToArgvA` documentado. Determine qual CRT ou parser específico da aplicação constrói o `argv` narrow.

Trate os mapeamentos como hipóteses específicas de code page, não como payloads universais. Transformações candidatas incluem soft hyphen para `-`, caracteres de barra fullwidth/compatibilidade para `/` ou `\`, e aspas ou letras de compatibilidade para equivalentes ASCII. Capture:

- code points Unicode submetidos e bytes codificados
- code page ativa do sistema/processo
- string wide antes da conversão
- bytes narrow e o `argv` final ou caminho de filesystem após a conversão

Usar APIs de caractere wide remove essa fronteira específica de conversão, mas não corrige injeção de opção comum.

### Reconhecimento

No código, localize a criação de processo e siga adiante até o consumidor:

```text
exec*  posix_spawn  subprocess  ProcessBuilder  Runtime.exec
CreateProcess  ShellExecute  child_process  os/exec  Command
```

Para cada argumento controlado pelo atacante, responda:

1. É um elemento de argv distinto ou parte de uma string de comando?
2. Pode começar com o prefixo de opção do alvo?
3. O marcador de fim de opções é suportado e está posicionado corretamente?
4. Um wrapper, a CRT, um shell ou o alvo o reparseia?
5. Pode selecionar um arquivo de response/config/auth ou injetar diretivas nele?
6. Qual opção ou subcomando do alvo transforma esse controle em capacidade de leitura, escrita, requisição, identidade ou execução?

Para teste black-box, compare um operando comum com variantes prefixadas por opção, com delimitador, com caractere de controle e com Unicode específico de plataforma. Case os testes com opções que realmente existem no binário/versão implantado.

### Validação

- Mostre o `argv` final ou a entrada do parser secundário, não apenas a linha de log da aplicação.
- Pareie o candidato com um controle onde os mesmos bytes permanecem um operando literal.
- Demonstre a opção, diretiva, subcomando, caminho ou handler exato selecionado.
- Reproduza contra o binário, runtime, code page e configuração implantados.
- Separe controle de opção, controle de argumento adicional, controle de diretiva arbitrária e execução de comando; são primitivas diferentes.

### Falsos positivos

- A entrada é um único elemento de argv e o alvo a trata apenas como operando posicional.
- `--` é suportado, colocado antes do valor e não é burlado por um subparser.
- Uma allowlist estrita impede prefixos de opção e todas as transformações posteriores os preservam.
- Um delimitador aparece apenas em logging ou formatação de exibição.
- Um caminho de response/config é controlável, mas seu conteúdo ou diretivas não.
- Um caractere Unicode é aceito mas nenhuma conversão narrow/Best-Fit ocorre.
- A opção injetada existe em outra release ou plataforma, mas não no alvo implantado.

### Remediação

- Use APIs de processo com array de argumentos e evite construção por shell/string.
- Insira `--` antes de operandos não confiáveis onde todo parser relevante suportar.
- Valide operandos contra a gramática da CLI alvo, não contra uma blacklist genérica de shell.
- Fixe nomes de opção e caminhos de configuração sensíveis à segurança em código confiável.
- Gere arquivos de configuração/auth com um serializador ciente do formato que rejeite caracteres de controle e duplicatas ambíguas.
- No Windows, mantenha os dados em APIs de caractere wide e verifique as regras de parsing do runtime filho.
- Aplique autorização novamente na operação privilegiada selecionada pela CLI.

### Resumo

Injeção de argumento é o controle do comportamento de um programa confiável por meio do seu argv ou de um parser alcançado a partir do argv. Preserve as fronteiras de parser no modelo: execução em forma de lista, tokenização de string de comando, conversão de runtime no Windows, parsing de opção e parsing de response/config-file são estágios distintos com condições de exploit distintas.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
