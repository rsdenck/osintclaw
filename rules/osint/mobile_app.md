# Mobile App Exposure

## Escopo
Superficie publica de apps moveis da organizacao autorizada.

## Permitido
- Metadados de loja, permissoes declaradas, versoes, politicas, certificados publicos.
- OSINT de endpoints publicos identificados pelo app autorizado.

## Checks
- Versao antiga com CVE -> atualizar.
- App falso/clone -> takedown.
- Endpoint hardcoded publico sensivel -> corrigir.
- Permissoes excessivas -> revisar.

## Proibido
- Engenharia reversa em app de terceiros sem autorizacao.
- Interceptacao de trafego de usuarios reais sem autorizacao.
