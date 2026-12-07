# Application Security (Blue Team)

## Regras
- SDLC seguro: threat modeling, code review, SAST/DAST/SCA.
- Gestao de segredos em vault.
- WAF e rate limiting para apps expostas.
- Logs de autenticacao/autorizacao/erros.

## Checks
- Dependencia vulneravel critica -> bloquear release ou mitigar.
- Endpoint sensivel sem auth -> critico.
- Falha de controle de acesso (IDOR/BOLA) em teste autorizado -> corrigir.
- Segredo em codigo -> rotacionar.
