# Containers and Kubernetes

## Regras
- Imagens com digest pinado.
- Nao rodar como root.
- RBAC minimo.
- Secrets em secret manager.
- Network policies.
- Scan de imagem e runtime.

## Checks
- Pod privilegiado -> alto.
- API server exposto -> critico.
- Secret em env sem controle -> medio/alto.
- Imagem latest em producao -> corrigir.
