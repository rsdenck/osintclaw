# Identity and Access

## Regras
- MFA para todos os acessos privilegiados e remotos.
- Least privilege e RBAC.
- Sem contas compartilhadas.
- Revisao de acessos periodica.
- Desativar contas inativas.
- SSO/IdP centralizado.

## Checks
- Admin sem MFA -> critico.
- Tokens/keys antigas -> rotacionar.
- Service account com privilegio excessivo -> reduzir.
- Login impossivel travel/MFA fatigue -> investigar.
