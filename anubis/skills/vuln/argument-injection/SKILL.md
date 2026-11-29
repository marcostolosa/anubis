---
name: argument-injection
description: Injeção de argumento em programa de linha de comando sem shell - contrabando de opção, parsing de response/config-file, breakout de fronteira de argumento e conversão Best-Fit de Unicode para ANSI no Windows
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Argument Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando dado influenciado pelo atacante chega a um programa de linha de comando confiável, mesmo sem shell no caminho. A pergunta é se essa entrada muda o **conjunto de opções, os operandos, a configuração, o subcomando ou o estado do parser** do programa downstream. Carregue `rce` quando há um shell parseando a string de comando, e `semantic_confusion` quando a validação e o consumidor final (CLI/filesystem/config) enxergam representações diferentes.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Argument injection é controlar o comportamento de um programa confiável pelo seu argv ou por um parser alcançado a partir do argv. Modele os estágios como fronteiras distintas - execução em forma de lista, tokenização de string de comando, conversão de runtime no Windows, parsing de opção e parsing de response/config-file - porque cada um tem condição de exploit própria.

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

Não trate todas as APIs de processo igual. POSIX `execve(path, argv, envp)` e APIs de subprocess em forma de lista preservam as fronteiras entre elementos do array - espaço em branco dentro de um elemento não cria outro argumento. Formas de shell/string introduzem tokenização antes de o programa alvo ver `argv`. A criação de processo no Windows normalmente serializa o array numa única string de linha de comando e deixa o runtime filho reparsear, com regras de quoting que diferem entre CRTs e aplicações. E alguns programas reparseiam de propósito um argumento como response file, arquivo de config, URL, expressão, template ou linguagem de comando aninhada. Registre a API exata, a plataforma, o runtime, o binário/versão alvo, o parser de opções e o `argv` final observado pelo filho.

### Primitiva 1: injeção de opção e subcomando

Um valor do atacante colocado onde se espera operando pode virar opção quando começa com o prefixo de opção:

```text
intended: ["tool", USER_VALUE]
supplied: USER_VALUE = "--output=/controlled/path"
actual:   tool parses an output option instead of an operand
```

Em vez de decorar um payload, inventarie as classes de opção relevantes à segurança: caminhos de output/upload/extração/log/cache/plugin/template/config; esquema de URL alternativo, proxy, certificado, credencial e arquivo de autenticação; hook, helper, filtro, interpretador, programa externo ou biblioteca dinâmica; override de config, definição de ambiente, diretório de trabalho e search path; subcomando que expõe recurso administrativo, de import/export, restore, diagnóstico ou execução. Verifique se o alvo suporta `--` como marcador de fim de opções e se a aplicação o posiciona antes do operando não confiável - sem assumir que toda CLI honra `--`, nem que ele vale depois que um subcomando troca para um segundo parser.

### Primitiva 2: breakout de fronteira de argumento

Precisa de um componente que reparseie ou reconstrua argumentos. Candidatos: construção de shell ou de string de comando; mismatch de quoting/escaping no Windows entre runtime pai e filho; launcher customizado sensível a newline, NUL, delimitador ou aspas; wrapper que junta um array e depois o divide; mapeamento CGI/interpretador que transforma dado de requisição em opção de linha de comando. Distinga os desfechos:

```text
["tool", "user --flag"]       # one argv element; no split by execve
["tool", "user", "--flag"]  # extra argv element reached the target
["tool", "@args.txt"]        # one element, then reparsed by the target
```

Log costuma renderizar array como string e pode sugerir falsamente uma divisão. Capture o argumento real do filho por instrumentação no código, processo wrapper, debugger, trace de auditoria, `/proc/<pid>/cmdline` ou o equivalente da plataforma.

### Primitiva 3: response file, config e auth file

Muitos programas confiáveis consomem uma segunda linguagem depois do parsing de argv: a sintaxe `@response-file` de compiladores, linkers, ferramental da JVM e launcher customizado; `--config`, `-K`, arquivo de credencial/auth, arquivo de include e caminho rc/profile; arquivo chave/valor delimitado por newline gerado de campos do atacante; conteúdo de arquivo onde caractere de controle cria nova diretiva, identidade, host ou opção. Trace a influência do atacante tanto sobre o **caminho do arquivo** quanto sobre o **conteúdo**. Quoting de shell correto não protege um arquivo depois tokenizado por outra gramática. Registre comportamento de chave duplicada, regra de newline, comentário, escaping, diretiva de include e precedência de primeiro/último valor.

### Best-Fit de Unicode para ANSI no Windows

No Windows, APIs de caractere narrow e caminhos de startup da CRT podem converter dado de linha de comando, ambiente ou filesystem de Unicode para uma code page ANSI. O mapeamento Best-Fit pode introduzir caractere ASCII depois de uma validação anterior. Fronteiras relevantes: `GetCommandLineA` ou um caminho de startup narrow `main(int, char **)`; `GetEnvironmentVariableA`, `GetCurrentDirectoryA` e APIs de filesystem narrow; transição de framework ou extensão nativa de UTF-16 para code page ANSI. `CommandLineToArgvW` é o parser documentado do Windows; não existe `CommandLineToArgvA` documentado - determine qual CRT ou parser da aplicação constrói o `argv` narrow.

Trate os mapeamentos como hipótese específica de code page, não como payload universal. Transformações candidatas incluem soft hyphen para `-`, caractere de barra fullwidth/compatibilidade para `/` ou `\`, e aspas ou letra de compatibilidade para equivalente ASCII. Capture: code points Unicode submetidos e bytes codificados; code page ativa do sistema/processo; string wide antes da conversão; bytes narrow e o `argv`/caminho final após a conversão. Usar APIs de caractere wide remove essa fronteira de conversão, mas não corrige injeção de opção comum.

### Reconhecimento

No código, localize a criação de processo e siga até o consumidor:

```text
exec*  posix_spawn  subprocess  ProcessBuilder  Runtime.exec
CreateProcess  ShellExecute  child_process  os/exec  Command
```

Para cada argumento controlado, responda: é elemento de argv distinto ou parte de uma string de comando? Pode começar com o prefixo de opção do alvo? O marcador de fim de opções é suportado e está bem posicionado? Algum wrapper, a CRT, um shell ou o alvo o reparseia? Pode selecionar um response/config/auth file ou injetar diretiva nele? Qual opção ou subcomando transforma esse controle em capacidade de leitura, escrita, requisição, identidade ou execução? Em black-box, compare um operando comum com variantes prefixadas por opção, com delimitador, com caractere de controle e com Unicode específico de plataforma - e case os testes com opções que de fato existem no binário/versão implantado.

### Validação

- Mostre o `argv` final ou a entrada do parser secundário, não só a linha de log da aplicação.
- Pareie o candidato com um controle onde os mesmos bytes seguem operando literal.
- Demonstre a opção, diretiva, subcomando, caminho ou handler exato selecionado.
- Reproduza contra o binário, runtime, code page e config implantados.
- Separe controle de opção, de argumento adicional, de diretiva arbitrária e execução de comando - são primitivas diferentes.

### Falsos positivos

- A entrada é um único elemento de argv e o alvo só a trata como operando posicional.
- `--` é suportado, colocado antes do valor e não é burlado por um subparser.
- Uma allowlist estrita barra prefixo de opção e toda transformação posterior o preserva.
- Um delimitador aparece só em logging ou exibição.
- Um caminho de response/config é controlável, mas o conteúdo ou a diretiva não.
- Um caractere Unicode é aceito, mas nenhuma conversão narrow/Best-Fit ocorre.
- A opção injetada existe em outra release ou plataforma, não no alvo implantado.

### Remediação

- Use APIs de processo em forma de array e evite construção por shell/string.
- Insira `--` antes de operando não confiável onde todo parser relevante suporta.
- Valide operando contra a gramática da CLI alvo, não contra blacklist genérica de shell.
- Fixe nome de opção e caminho de config sensíveis em código confiável.
- Gere arquivo de config/auth com serializador ciente do formato que rejeite caractere de controle e duplicata ambígua.
- No Windows, mantenha o dado em APIs de caractere wide e verifique as regras de parsing do runtime filho.
- Reaplique autorização na operação privilegiada selecionada pela CLI.

### Resumo

Preserve as fronteiras de parser no modelo: execução em forma de lista, tokenização de string de comando, conversão de runtime no Windows, parsing de opção e parsing de response/config-file são estágios distintos, com condições de exploit distintas.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
