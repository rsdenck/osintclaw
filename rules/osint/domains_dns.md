# Domains and DNS

## Escopo
Inventario de dominios/subdominios autorizados, DNS, certificados e exposicao.

## Coleta permitida
- Registros A/AAAA/CNAME/MX/TXT/NS/SOA/CAA.
- Certificados publicos (CT logs) para ativos autorizados.
- Historico DNS publico de ativos autorizados.

## Checks
- Subdominio aponta para host inexistente (takeover candidate) -> validar sem explorar.
- CNAME para servico de terceiros descontinuado -> marcar risco e exigir validacao manual.
- MX/SPF/DKIM/DMARC ausentes ou fracos -> risco de spoofing.
- CAA ausente -> reduzir controle de emissao de certificados.
- Registros TXT expondo segredos/chaves -> remover e rotacionar.
- Wildcard excessivo -> revisar exposicao.
- DNS aberto/transferencia de zona (AXFR) em ativo autorizado -> severidade alta.

## Evidencia
- dominio, registro, valor, fonte, timestamp, resolvers usados.

## Acao defensiva
- Remover registros obsoletos.
- Aplicar DMARC p=reject/quarantine conforme maturidade.
- Habilitar CAA.
- Corrigir takeover antes de divulgar.
