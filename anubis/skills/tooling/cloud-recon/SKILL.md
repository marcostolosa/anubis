---
name: cloud-recon
description: "Enum e auditoria de nuvem: identidade e permissoes com awscli/enumerate-iam, auditoria multi-cloud com ScoutSuite e Prowler (AWS/Azure/GCP), exploit AWS com Pacu, e Kubernetes com kubectl/kube-hunter."
license: Apache-2.0
metadata:
  author: anubis
  category: cloud
---

# Playbook CLI de recon de nuvem

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Conta/recurso fora de escopo = pare.

## Quando usar
Quando o engajamento inclui um ambiente de nuvem (AWS/Azure/GCP) ou cluster Kubernetes,
ou quando voce obtem uma credencial de nuvem (access key, token, service account). Para
a metodologia por provedor, veja as skills `cloud/aws`, `cloud/azure`, `cloud/gcp`,
`cloud/kubernetes`; esta skill e o playbook das FERRAMENTAS.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); a conta/
  subscription/projeto/cluster precisa estar in-scope (nuvem vaza para fora do escopo
  com facilidade - confirme o que pode tocar).
- Ferramentas no sandbox: `aws` (awscli), `scout` (ScoutSuite), `prowler`, `pacu`,
  `enumerate-iam` (em /opt/enumerate-iam), `kubectl`, `kube-hunter`. Confirme cada uma.
- Credenciais via env (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`)
  ou `aws configure`; NUNCA logue a credencial em claro no relatorio.

## Procedimento
Identidade e permissoes (AWS):
```
aws sts get-caller-identity                          # quem sou eu (conta/arn)
python /opt/enumerate-iam/enumerate-iam.py --access-key <AK> --secret-key <SK>   # permissoes por brute de API
aws s3 ls                                             # buckets acessiveis
aws iam list-users ; aws iam list-roles               # se tiver permissao
```
Auditoria (multi-cloud, so leitura):
```
scout aws                                             # ScoutSuite: relatorio HTML de misconfig (AWS)
scout azure --cli ; scout gcp                          # Azure/GCP
prowler aws                                           # Prowler: checks de seguranca (CIS/etc.)
prowler aws --severity critical high                  # foca severidade
```
Exploit AWS (interativo):
```
pacu                                                  # framework de exploit AWS (modulos por servico)
```
Kubernetes:
```
kubectl auth can-i --list                             # o que a credencial atual pode
kubectl get pods,secrets,roles -A                     # inventario (se permitido)
kube-hunter --remote <IP_DO_CLUSTER>                  # caca de vulns no cluster (remoto)
```
Regras de uso:
- Prefira acoes de LEITURA/enum; nao crie/altere/derrube recursos sem autorizacao explicita.
- ScoutSuite/Prowler sao auditores (nao exploram); Pacu altera estado - use com cuidado.
- Credenciais de nuvem saem do escopo facil: so audite a conta/projeto/cluster autorizado.

## Evidência a capturar
- O caller-identity, a permissao perigosa (ex.: `s3:*`, `iam:PassRole`), o recurso
  exposto (bucket publico, secret) ou o check do Prowler/ScoutSuite; sem vazar a
  credencial; timestamp, vinculado ao finding.

## Saída esperada
Identidade e permissoes efetivas da credencial, misconfigs priorizadas (Prowler/
ScoutSuite), recursos expostos e caminho de escalonamento/lateral na nuvem/cluster,
registrados no grafo.
