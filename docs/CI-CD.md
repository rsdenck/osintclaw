# CI/CD

Este documento descreve o pipeline de CI/CD do OSINTClaw.

## Visao geral

- `CI` (`.github/workflows/ci.yml`): lint, testes, cobertura e build em pushes e pull requests.
- `Security` (`.github/workflows/security.yml`): CodeQL, Gitleaks, OSV Scanner e OpenSSF Scorecard.
- `Dependency Review` (`.github/workflows/dependency-review.yml`): revisao de dependencias em pull requests para `main`.
- `Release` (`.github/workflows/release.yml`): build de artefatos e publicacao de GitHub Release em tags `v*`.
- `OSINTClaw` (`.github/workflows/osintclaw.yml`): execucao agendada/manual do pipeline defensivo com geracao de artifacts.

## CI

O workflow de CI executa:

### Python

- Matriz: Python 3.11, 3.12 e 3.13.
- Instalacao: `pip install -e ".[dev]"`.
- Lint: `ruff check src tests` e `ruff format --check src tests`.
- Testes: `pytest --cov=osintclaw --cov-report=term-missing --cov-report=xml`.
- Build: `python -m build`.

### Go (helper)

- Diretorio: `cmd/osintclaw-go`.
- Validacoes: `gofmt`, `go vet`, `go test -v ./...`, `go build`.

## Seguranca

O workflow de seguranca executa:

- **CodeQL** para Python e Go.
- **Gitleaks** para deteccao de segredos.
- **OSV Scanner** para vulnerabilidades em dependencias/manifestos.
- **OpenSSF Scorecard** para boas praticas de supply chain (upload SARIF para code scanning).

O workflow `Dependency Review` bloqueia PRs que introduzam dependencias com severidade alta (quando o Dependency Graph esta habilitado no repositorio).

## Politicas do pipeline

- Actions pinadas por SHA.
- `permissions` minimas por workflow/job.
- `concurrency` para evitar execucoes redundantes.
- `timeout-minutes` em jobs.
- Sem deploy automatico para producao.
- Sem secrets no repositorio; usar GitHub Secrets/Variables quando necessario.

## Execucao local

Python:

```bash
python3 -m pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
pytest --cov=osintclaw --cov-report=term-missing
python -m build
```

Go:

```bash
cd cmd/osintclaw-go
go fmt ./...
go vet ./...
go test ./...
go build ./...
```

Observacao: em ambientes com Go instalado via pacote do sistema, pode ser necessario ajustar `GOROOT`/`PATH` para usar o toolchain correto.
