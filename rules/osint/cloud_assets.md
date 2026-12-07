# Cloud and External Assets

## Escopo
Ativos cloud publicos autorizados e exposicao de servicos gerenciados.

## Checks
- Storage bucket publico -> validar conteudo sem baixar dados sensiveis.
- Endpoint cloud exposto com admin -> alto.
- Certificado/hostname de cloud fora de inventario -> shadow IT.
- Metadados de servico indicam componente vulneravel -> correlacionar CVE.
- IP/host cloud sem owner -> identificar e remover.

## Acao
- Fechar acesso publico.
- Aplicar IAM least privilege.
- Inventariar ativo.
