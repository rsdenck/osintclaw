# Web Surface

## Escopo
Superficie web e APIs publicas de ativos autorizados.

## Coleta permitida
- Headers de seguranca, robots/sitemap, paginas publicas, arquivos publicos indexados.
- Metadados de documentos publicos.
- Endpoints publicos documentados.

## Checks
- HSTS/CSP/X-Frame-Options/X-Content-Type-Options ausentes -> hardening.
- Cookies sem Secure/HttpOnly/SameSite -> risco de sessao.
- CORS permissivo (`*` com credenciais) -> alto.
- Diretorio listing/arquivos sensiveis publicos (.env, backup, dump) -> critico; reportar sem baixar dados sensiveis.
- API sem autenticacao para dados sensiveis -> critico.
- Erros verbosos/stack traces -> medio.
- Paginas de admin/login expostas sem rate limit/MFA -> alto.

## Evidencia
- URL, resposta, header, screenshot redigido, timestamp.

## Acao defensiva
- Remover exposicao.
- Aplicar headers.
- Revisar autenticacao/autorizacao.
- Rotacionar segredos expostos.
