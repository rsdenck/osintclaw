# Evidencias de validacao local (CI/CD)

Data: 2026-12-07
Branch: feat/osintclaw-cicd

## Comandos executados

### Python
- `python3 -m pytest -q` -> 22 passed
- `ruff check src tests` -> All checks passed
- `python3 -m build` -> nao executado localmente com sucesso completo por falta de isolamento de rede/deps no ambiente (pip nao conseguiu baixar setuptools wheel via rede neste ambiente)

### Go
- `go test ./...` (com `GOFIPS140=off GOROOT=/usr/local/go PATH=/usr/local/go/bin:...`) -> ok (`PASS`)
- `go vet ./...` e `go build ./...` -> ok
- `gofmt` validado implicitamente no desenvolvimento; workflow inclui check explicito

## Observacoes
- Ambiente local: Python 3.9.25, Go 1.26.10 (toolchain do sistema com mismatch de GOROOT; validado usando `/usr/local/go`).
- Actions de workflows foram pinadas por SHA com referencia de versao em comentario.
- Nenhum segredo foi adicionado aos arquivos versionados.
