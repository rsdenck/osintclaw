# Reporting and Evidence

## Campos minimos
- id, titulo, tipo, ativo/escopo, severidade, confianca, fonte, timestamp.
- evidencia (URL publica, hash, captura redigida), observacao.
- impacto, recomendacao, status.

## Confianca
- Alta: evidencia direta e reproduzivel.
- Media: evidencia indireta ou correlacao forte.
- Baixa: sinal fraco/nao confirmado.

## Severidade
- Critica: exploracao ativa ou exposicao de dado/servico critico.
- Alta: vulnerabilidade exploravel com exposicao real.
- Media: fraqueza relevante sem prova de exploracao.
- Baixa: hygiene/configuracao.

## Regras
- Nunca copiar dados pessoais para relatorio.
- Redigir segredos, tokens, emails pessoais e IDs sensiveis.
- Distinguir "confirmado" de "potencial".
- Incluir comando/consulta apenas quando seguro e reproduzivel.
