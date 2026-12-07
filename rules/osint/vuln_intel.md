# Vulnerability Intelligence

## Fontes
- NVD, CISA KEV, vendor advisories, OSV, FIRST EPSS, CVE.org.

## Correlacao
- Mapear CVE -> produto/versao -> ativo autorizado.
- Priorizar por: exploracao ativa (KEV), EPSS, CVSS, exposicao externa, criticidade do ativo.
- Confirmar aplicabilidade antes de declarar vulneravel.

## Checks
- CVE em KEV afetando ativo exposto -> prioridade critica.
- CVE critica com exploit publico e ativo externo -> prioridade alta.
- CVE sem versao afetada confirmada -> marcar como "possivel", nao "confirmado".
- Produto EOL -> risco estrutural.

## Saida
- CVE, produto, versao, ativo, exposicao, evidencia, prioridade, acao.

## Acao defensiva
- Patch/mitigacao virtual.
- Isolamento temporario.
- WAF/IPS rule quando aplicavel.
- Monitorar IOC/TTP relacionado.
