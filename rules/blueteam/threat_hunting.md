# Threat Hunting

## Base
Hipoteses guiadas por inteligencia, CVEs ativas, TTPs e anomalias.

## Ciclo
hipotese -> coleta -> analise -> decisao -> deteccao/regra.

## Hunts prioritarios
- Execucao suspeita (PowerShell, LOLBins).
- Persistencia (cron, services, Run keys, tasks).
- C2 beaconing/DNS anomalo.
- Movimentacao lateral.
- Exfiltracao.
- Contas novas/privilegios elevados.

## Saida
- achado, evidencia, IOC, recomendacao, nova deteccao.
