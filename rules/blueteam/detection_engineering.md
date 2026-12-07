# Detection Engineering

## Ciclo
hipotese -> dados -> regra -> teste -> deploy -> tuning -> metricas.

## Regras
- Toda regra deve ter: objetivo, log source, query, falso positivo esperado, resposta.
- Mapear para MITRE ATT&CK quando possivel.
- Testar com amostras benignas e maliciosas simuladas.
- Versionar regras (detections-as-code).
- Medir precision/recall operacional (FP rate, MTTD).

## Checks
- Regra sem owner -> corrigir.
- Regra sem teste -> nao promover para producao.
- FP alto sem ajuste -> revisar threshold/contexto.
