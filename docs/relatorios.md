# Relatórios do 4NUB15

`anubis report` lê um `graph.json` ou `findings.json` e aceita os formatos
`md`, `json`, `csv`, `sarif`, `pdf`, `html` e `sysreptor`. O JSON nativo
identifica seu contrato como `4nub15.findings/v1` e preserva os campos
existentes `tool`, `summary` e `findings`. Para PDF, indique um arquivo
com `--out`.

Ao concluir um scan, a CLI mostra o caminho do `findings.json` salvo em
`anubis_runs/reports/`. O arquivo está disponível nos modos com um ou
mais agentes. Para conferir ID, severidade, verificação e IDs de evidência
no terminal, use `anubis view caminho/do/run`. Os dois comandos também
aceitam o caminho direto do arquivo.

Para acompanhar um run multiagente, use `anubis view caminho/do/run --live`.
O mapa no terminal mostra agente, papel, ID da tarefa, estado e horário da
última mudança. Ele se atualiza quando o runner grava `graph.json`. Os
estados entre duas gravações podem não aparecer. Saia com Ctrl+C.

## Evidências e visualização

Associe um arquivo coletado a um finding pelo ID. O comando imprime o
caminho do novo relatório. Use esse caminho para gerar a página HTML.

```bash
anubis evidence --run caminho/do/run --finding F-1 --file revisao.txt
anubis view caminho/do/novo/findings.json --html relatorio.html
```

O registro inclui o nome do arquivo, o tamanho e o SHA-256. Guarde o arquivo
original separadamente para conferir o hash. O status de verificação do
finding é preservado. O HTML abre localmente no navegador.

Para registrar uma revisão manual, use `confirmed`, `fixed` ou
`inconclusive` e informe a justificativa.

```bash
anubis review --run caminho/do/novo/findings.json --finding F-1 \
  --verdict fixed --note "Configuração corrigida e revisada."
```

O comando gera outra cópia do relatório. O histórico de decisões aparece
nos formatos JSON, Markdown, PDF, SARIF e HTML. O campo de verificação
original continua disponível ao lado das decisões do operador.

### Revisão com Claude Code ou Codex

Para revisar findings salvos usando uma assinatura, gere um texto editável:

```bash
anubis review-prompt --run caminho/do/findings.json
```

Confira os dados antes de colar a saída no Claude Code ou no Codex,
autenticado com sua assinatura no cliente oficial. A saída contém o ID,
título, severidade, status, resumo, recomendação e contagem das referências
de evidência. A CLI gera o texto localmente. A seleção de modelo para
`anubis scan` pode usar API (`--llm api`) ou o login local das assinaturas
(`--llm codex` / `--llm claude`). Consulte a seção "Conectar uma LLM" do
README para autenticação e configuração persistente.

## SysReptor

Escolha o design no projeto de destino do SysReptor e configure o
`reptor conf` uma vez para apontar para esse projeto. Use um design com
os campos predefinidos que deseja exibir.

```bash
anubis report --run caminho/do/run --format sysreptor --out findings.sysreptor.json
reptor finding < findings.sysreptor.json
```

Os findings entram como rascunhos. O exportador usa os campos predefinidos
do SysReptor, preenche o vetor CVSS 3.1 quando válido e usa `n/a` nos
demais casos. Uma pontuação sem vetor compatível fica na descrição, junto
dos IDs de evidência e do status de verificação. Arquivos de evidência e
PoCs não são incluídos no JSON de importação. Os campos adicionais são
opcionais para que runs antigos continuem legíveis.

O comando de importação cria registros. Reexecutá-lo pode duplicar os
findings no projeto. Consulte a
[documentação de importação](https://docs.sysreptor.com/cli/projects-and-templates/finding).
