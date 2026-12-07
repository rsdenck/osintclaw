# Network and Infrastructure

## Escopo
Exposicao de infraestrutura publica de ativos autorizados.

## Coleta permitida
- ASN, ranges publicos, banners publicos, portas visiveis por fontes passivas.
- Metadados de servicos expostos (produto/versao quando publicamente visivel).

## Checks
- Servicos administrativos expostos (RDP/SSH/WinRM/VNC/Telnet) -> alto.
- Bancos de dados expostos (MySQL/Postgres/Mongo/Redis/Elasticsearch) -> critico.
- Painel de gerenciamento sem MFA -> alto.
- Versao de software EOL/sem patch -> correlacionar com CVE.
- Certificado TLS expirado/autoassinado em producao -> medio.
- Banner revela versao sensivel -> reduzir fingerprinting.

## Evidencia
- IP/host, porta, servico, banner, fonte, data.

## Acao defensiva
- Restringir por VPN/allowlist.
- Exigir MFA.
- Patch/upgrade.
- Remover servicos desnecessarios.
