# Contrato de tradução — skills do 4NUB15

Passada de reescrita pt-BR sobre os SKILL.md já portados (estrutura pronta,
corpo em inglês). O alvo é **texto nosso, intenção idêntica**.

## Regra dura

Zero perda de intenção. Toda técnica, bypass, payload, header, status code,
flag, versão, endpoint, caminho, nome de ferramenta e condição de borda que
existe no original tem que existir no resultado. Se o original lista 9 vetores,
o resultado lista 9. Não "resuma a lista", não funda dois itens em um, não
acrescente item que não estava lá.

## O que traduzir

- Todo o texto corrido, títulos de subseção e descrição do frontmatter.
- Comentários dentro de blocos de código (opcional, se ajudar a leitura).
- Nomes de seção do esqueleto ANUBIS permanecem **exatamente** como estão:
  `## Quando usar`, `## Pré-requisitos / escopo`, `## Procedimento`,
  `## Evidência a capturar`, `## Saída esperada`.

## O que NÃO tocar

- Frontmatter além de `description`: `name`, `license`, `metadata.author`,
  `metadata.category`, `metadata.origin` ficam byte a byte iguais.
- Comandos, flags, caminhos, URLs, payloads, HTML, JSON, YAML, regex, nomes de
  header e de ferramenta. Ficam em backtick como no original, idênticos.
  Não "corrija" um payload para parecer mais seguro. Não troque `127.0.0.1`
  por placeholder. Não invente domínio de exemplo onde o original usava outro.
- Quantidade de blocos de código e de itens de lista (sinal de perda de conteúdo).
- Atribuição de origem: `metadata.origin` é o recibo da fonte.

## Como escrever

- Português do Brasil, técnico, direto. Sem "é importante notar", sem
  "vale ressaltar", sem disclaimer novo, sem aviso jurídico acrescentado — o
  cabeçalho de uso autorizado já existe e não se repete.
- Reescreva, não transliterar. "Treat every user-influenced string as untrusted"
  → "Trate toda string influenciada pelo usuário como não confiável", não
  "Tratar cada string influenciada por usuário como não confiável".
- Termo técnico consagrado fica em inglês: payload, bypass, sink, gadget, shell,
  crawler, fingerprint. Nada de "carga útil".
- Mantenha o tempo verbal do playbook: instrução no imperativo ("Envie",
  "Verifique", "Compare"), descrição no presente.
- Preserve a densidade. Onde o original é telegráfico, o resultado é telegráfico.

## Exemplo de calibragem

Original:

```
XSS persists because context, parser, and framework edges are complex. Treat
every user-influenced string as untrusted until it is strictly encoded for the
exact sink and guarded by runtime policy (CSP/Trusted Types).
```

Resultado:

```
XSS persiste porque as bordas de contexto, parser e framework são complexas.
Trate toda string influenciada pelo usuário como não confiável até ela estar
estritamente codificada para o sink exato e protegida por política de runtime
(CSP/Trusted Types).
```

## Antes de salvar

1. O arquivo tem as 5 seções do esqueleto? 
2. O número de blocos ``` bate com o original?
3. Todo backtick com comando/payload foi preservado?
4. Sobrou frase em inglês fora de bloco de código? (nome de produto e termo
   técnico não contam)
5. Gravar em UTF-8, sobrescrevendo o mesmo caminho.
