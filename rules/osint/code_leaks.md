# Code and Secret Leaks

## Escopo
Exposicao publica de codigo, segredos e configuracoes.

## Checks
- Chaves API/tokens/senhas em repos publicos -> rotacionar e revogar.
- .env, dumps, backups, chaves privadas expostas -> critico.
- Segredo em historico git -> reescrever historico apenas quando autorizado e rotacionar.
- Repositorio interno espelhado publicamente -> remover acesso e auditar.
- Credencial em paste/indexador publico -> invalidar.

## Regra
- Nunca validar segredo em sistema de terceiros sem autorizacao.
- Reportar apenas evidencia redigida.
