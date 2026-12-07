# Supply Chain

## Escopo
Dependencias, pacotes, imagens, CI/CD e fornecedores.

## Checks
- Dependencia com CVE critico/KEV -> priorizar.
- Pacote typosquat/confusion attack -> bloquear e investigar.
- Imagem container sem tag fixa/digest -> risco de drift.
- Segredo em repositorio publico -> rotacionar imediatamente.
- Action/workflow de terceiros nao pinado -> pin por SHA.
- SBOM ausente para servico critico -> gerar.

## Evidencia
- pacote, versao, CVE, fonte, caminho, commit/build afetado.

## Acao defensiva
- Atualizar dependencia.
- Pinagem de versao/digest.
- Rotacao de segredos.
- Politica de provenance/SLSA.
