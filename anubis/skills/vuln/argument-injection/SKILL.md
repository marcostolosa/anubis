---
name: argument-injection
description: Controle de programa de linha de comando confiavel sem shell no caminho - contrabando de opcao e subcomando, parsing de response/config/auth file, breakout de fronteira de argumento e conversao Best-Fit de Unicode para ANSI no Windows
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Argument Injection

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use sempre que um dado que o atacante influencia chega até um programa de linha de comando
confiável, mesmo sem shell nenhum no caminho. A pergunta que guia tudo: essa entrada
consegue mexer no **conjunto de opções, nos operandos, na config, no subcomando ou no
estado do parser** do programa que roda lá na ponta? Não precisa de `/bin/sh` para ser
grave. Um valor que começa com `-` já é capaz de virar flag e, com a flag certa, isso vira
leitura de arquivo, escrita, requisição de rede, troca de identidade ou execução. Carregue
`rce` quando existe um shell de fato interpretando a string de comando, e
`semantic_confusion` quando o validador e o consumidor final (CLI, filesystem, config)
enxergam representações diferentes do mesmo byte.

A inversão de premissa que o dev não faz: ele acha que, sem shell, "não dá pra injetar
comando". Para você, todo elemento de argv que o atacante toca é hostil até ficar provado
que o alvo só o trata como operando posicional e que nenhuma camada posterior o reparseia.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).
- Visibilidade do argv real do processo filho sempre que possível (instrumentação,
  wrapper, debugger, `/proc/<pid>/cmdline`). Sem isso você argumenta no escuro.

## Procedimento
Argument injection é fazer um programa confiável se comportar fora do previsto manipulando
o `argv` dele, ou um parser que se alcança a partir do `argv`. O erro clássico é tratar
"criação de processo" como uma caixa única. Não é. Modele cada estágio como uma fronteira
distinta - execução em forma de lista, tokenização de string de comando, conversão de
runtime no Windows, parsing de opção e parsing de response/config/auth file - porque cada
fronteira tem a sua própria condição de exploit e o seu próprio controle que falha.

### Modele toda fronteira de parser

Monte a cadeia de transformação real, do byte que entra ao parser que consome:

```text
request value
  -> application validation
  -> argv builder or command-line string serializer
  -> OS/process creation API
  -> runtime argv construction
  -> target option parser
  -> response/config/auth file parser, URL parser, or subcommand
```

Não trate toda API de processo igual, porque elas preservam fronteira de formas diferentes:

- POSIX `execve(path, argv, envp)` e APIs de subprocess em forma de lista
  (`subprocess.run([...])`, `ProcessBuilder`, `exec.Command(name, args...)`) preservam a
  fronteira entre elementos do array. Espaço em branco dentro de um elemento NÃO cria outro
  argumento. Aqui o problema quase nunca é split - é injeção de opção.
- Formas de shell/string (`subprocess.run(cmd, shell=True)`, `Runtime.exec(String)`,
  `os.system`, backtick) introduzem tokenização antes de o alvo ver o `argv`. Esse é
  território de `rce`, mas também de argument injection quando o shell apenas re-divide.
- A criação de processo no Windows serializa o array numa única string de linha de comando
  e deixa o runtime do filho reparsear, com regras de quoting que divergem entre CRTs,
  entre `CommandLineToArgvW` e o parser `msvcrt`, e entre aplicações. Um array
  aparentemente seguro no pai pode se re-tokenizar no filho.
- Alguns programas reparseiam de propósito um argumento como response file, config, URL,
  expressão, template ou linguagem de comando aninhada. Aí o argv é só o envelope.

Registre sempre: a API exata, a plataforma, o runtime, o binário e a versão do alvo, o
parser de opções usado (getopt longo, getopt curto agrupável, parser próprio) e o `argv`
final que o filho recebeu.

### Primitiva 1: injeção de opção e subcomando

Um valor do atacante colocado onde se espera operando vira opção assim que começa com o
prefixo de opção do alvo:

```text
intended: ["tool", USER_VALUE]
supplied: USER_VALUE = "--output=/controlled/path"
actual:   tool interpreta uma opção de output em vez de um operando
```

Em vez de decorar um payload único, inventarie as classes de opção que importam para
segurança e cruze com o binário real:

- Caminho de output, upload, extração, log, cache, plugin, template ou config (escrita
  arbitrária de arquivo).
- Esquema de URL alternativo, proxy, certificado, credencial e arquivo de autenticação
  (SSRF, roubo de credencial, downgrade de TLS).
- Hook, helper, filtro, interpretador, programa externo ou biblioteca dinâmica (execução).
- Override de config, definição de ambiente, diretório de trabalho e search path.
- Subcomando que expõe função administrativa, de import/export, restore, diagnóstico ou
  execução direta.

Exemplos concretos de opções que convertem controle em capacidade (confira a existência e
a sintaxe na versão implantada antes de usar):

```text
curl        -o/--output, --config/-K (lê flags de arquivo), -F @file, --upload-file
wget        --post-file=/etc/passwd, --output-document, --input-file, --execute
tar         --to-command=cmd (executa por entrada), --use-compress-program=cmd, -C
zip/unzip   -T (unzip chama programa de teste), -TT (comando customizado)
git         -c core.sshCommand=..., -c core.fsmonitor=..., --upload-pack/--receive-pack
ssh/scp     -oProxyCommand=..., -oLocalCommand=..., -F arquivo de config controlado
rsync       -e cmd, --rsh=cmd
find        -exec cmd {} ;
ImageMagick delegate/-write label:@/etc/passwd (clássico de SVG/MVG)
mysql/psql  --init-command, -e, opções que leem rc files
```

Dois pontos que derrubam o bypass ingênuo:

- Marcador de fim de opções (`--`). Verifique se o alvo o suporta E se a aplicação o
  posiciona antes do operando não confiável. Muita CLI honra `--`, mas nem todas, e ele
  deixa de valer depois que um subcomando troca para um segundo parser (`git`, `docker`,
  `kubectl` têm parsers por subcomando). Não assuma cobertura universal.
- `argv[0]` e agrupamento de flags curtas (`-abc` = `-a -b -c`) ampliam a superfície quando
  o atacante controla o começo de uma string curta.

### Primitiva 2: breakout de fronteira de argumento

Aqui você precisa de um componente que reparseie ou reconstrua argumentos. Candidatos:
construção de shell ou de string de comando; mismatch de quoting/escaping no Windows entre
runtime pai e filho; launcher customizado sensível a newline, NUL, delimitador ou aspas;
wrapper que junta um array numa string e depois a divide de novo; mapeamento
CGI/interpretador que transforma campo de requisição em opção de linha de comando (o velho
Shellshock-adjacente de CGI). Distinga os três desfechos, porque são impactos diferentes:

```text
["tool", "user --flag"]      # um elemento de argv; execve nao divide
["tool", "user", "--flag"]   # elemento extra chegou ao alvo (breakout de fato)
["tool", "@args.txt"]        # um elemento, depois reparseado pelo alvo (primitiva 3)
```

Cuidado com a armadilha de evidência: log quase sempre renderiza o array como string e
sugere falsamente uma divisão que não aconteceu. Nunca feche o finding pela linha de log.
Capture o argumento real do filho por instrumentação no código, processo wrapper, debugger,
trace de auditoria (auditd `execve`, Sysmon `CommandLine`/`ParentCommandLine`),
`/proc/<pid>/cmdline` (campos separados por NUL) ou o equivalente da plataforma.

### Primitiva 3: response file, config e auth file

Muito programa confiável consome uma segunda linguagem depois do argv, e quoting de shell
correto não protege nada depois que outra gramática tokeniza o conteúdo:

- Sintaxe `@response-file` de compiladores, linkers, ferramental da JVM
  (`java @args`, `javac @file`), `curl -K`, e launchers customizados.
- `--config`, `-K`, arquivo de credencial/auth, arquivo de include, caminho rc/profile
  (`.netrc`, `.curlrc`, `.gitconfig`, `ssh_config`).
- Arquivo chave/valor delimitado por newline gerado a partir de campos do atacante: um
  `\n` injetado cria nova diretiva, nova identidade, novo host ou nova opção.
- Conteúdo onde um caractere de controle abre uma diretiva nova.

Trace a influência do atacante sobre o **caminho do arquivo** e sobre o **conteúdo**, que
são dois vetores separados. Registre comportamento de chave duplicada, regra de newline,
comentário, escaping, diretiva de include e precedência de primeiro/último valor - tudo
isso muda o que vence quando você injeta.

### Best-Fit de Unicode para ANSI no Windows

No Windows, APIs de caractere narrow e caminhos de startup da CRT convertem dado de linha
de comando, ambiente ou filesystem de Unicode para uma code page ANSI. O mapeamento
Best-Fit é o pulo do gato: ele introduz um caractere ASCII **depois** de uma validação que
olhou o Unicode original e deixou passar. O validador viu um caractere "inofensivo", o
consumidor viu um `-`, um `/` ou uma aspa.

Fronteiras relevantes: `GetCommandLineA` ou um startup narrow `main(int, char **)`;
`GetEnvironmentVariableA`, `GetCurrentDirectoryA` e APIs de filesystem narrow; transição de
framework ou extensão nativa de UTF-16 para code page ANSI. `CommandLineToArgvW` é o parser
documentado; não existe `CommandLineToArgvA` documentado, então determine qual CRT ou
parser da aplicação constrói o `argv` narrow.

Trate cada mapeamento como hipótese específica de code page, não como payload universal.
Transformações candidatas: soft hyphen (U+00AD) e outros traços Unicode para `-`; barra
fullwidth/compatibilidade (U+FF0F, U+2215) para `/`; backslash fullwidth (U+FF3C) para
`\`; aspas tipográficas e letras de largura total para o equivalente ASCII. Capture: os
code points Unicode submetidos e os bytes codificados; a code page ativa do sistema e do
processo; a string wide antes da conversão; e os bytes narrow e o `argv`/caminho final
depois dela. Usar APIs wide remove essa fronteira de conversão, mas não conserta injeção de
opção comum.

### Reconhecimento

No código, localize a criação de processo e siga até o consumidor:

```text
exec*  posix_spawn  subprocess  ProcessBuilder  Runtime.exec
CreateProcess  ShellExecute  child_process  os/exec  Command
```

Para cada argumento controlado, responda: é elemento de argv distinto ou parte de uma
string de comando? Pode começar com o prefixo de opção do alvo? O marcador de fim de opções
é suportado e está bem posicionado (e sobrevive ao subcomando)? Algum wrapper, a CRT, um
shell ou o próprio alvo o reparseia? Dá para selecionar um response/config/auth file ou
injetar diretiva dentro dele? Qual opção ou subcomando exato transforma esse controle em
leitura, escrita, requisição, identidade ou execução? Em black-box, compare um operando
comum contra variantes prefixadas por opção, com delimitador, com caractere de controle e
com Unicode específico de plataforma, sempre casando os testes com opções que de fato
existem no binário e na versão implantados.

### Validação

- Mostre o `argv` final ou a entrada do parser secundário, não só a linha de log da
  aplicação.
- Pareie o candidato com um controle onde os mesmos bytes seguem como operando literal.
- Demonstre a opção, diretiva, subcomando, caminho ou handler exato que foi selecionado.
- Reproduza contra o binário, runtime, code page e config implantados.
- Separe os veredictos: controle de opção, argumento adicional, diretiva arbitrária e
  execução de comando são primitivas diferentes, com severidade diferente. Não infle.

### Falsos positivos

- A entrada é um único elemento de argv e o alvo só a trata como operando posicional.
- `--` é suportado, colocado antes do valor e não é burlado por um subparser.
- Allowlist estrita barra o prefixo de opção e toda transformação posterior o preserva.
- O delimitador aparece só em logging ou exibição, não no argv real.
- O caminho de response/config é controlável, mas o conteúdo e a diretiva não.
- Um caractere Unicode é aceito, mas nenhuma conversão narrow/Best-Fit acontece.
- A opção injetada existe em outra release ou plataforma, não no alvo implantado.

### Remediação

- Use APIs de processo em forma de array e evite construção por shell/string.
- Insira `--` antes do operando não confiável onde todo parser relevante o suporta,
  revalidando depois de cada subcomando.
- Valide o operando contra a gramática da CLI alvo (prefixo de opção, nome de flag), não
  contra blacklist genérica de shell.
- Fixe nome de opção e caminho de config sensíveis em código confiável; nunca deixe o
  cliente escolher `--config`, `-o`, `--exec` e afins.
- Gere arquivo de config/auth com serializador ciente do formato que rejeite caractere de
  controle e duplicata ambígua.
- No Windows, mantenha o dado em APIs de caractere wide e verifique as regras de parsing do
  runtime filho.
- Reaplique autorização na operação privilegiada que a CLI acabou selecionando.

### Resumo

Preserve as fronteiras de parser no modelo: execução em forma de lista, tokenização de
string de comando, conversão de runtime no Windows, parsing de opção e parsing de
response/config/auth file são estágios distintos, com condições de exploit distintas. O
finding fecha no argv do filho, não na linha de log do pai.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- o `argv` real do processo filho ou a entrada do parser secundário, lado a lado com o
  controle onde os mesmos bytes ficam como operando literal,
- resultado observado que prova o impacto (dado vazado, execução, bypass, arquivo escrito).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS,
classificação OWASP e evidência vinculada, separando controle de opção, argumento
adicional, diretiva arbitrária e execução de comando.
