# Seguranca

## Principios

- Coleta apenas passiva/OSINT defensivo e alvos autorizados.
- Sem exploits, brute force, bypass de autenticacao ou instrucoes ofensivas.
- Sem publicacao de PII, credenciais, tokens, IDs pessoais ou dados de deanonymization.
- Segredos nunca devem ser versionados.

## Segredos e configuracao

- Use `configs/osintclaw.example.yaml` como modelo.
- Mantenha configuracoes locais em `configs/osintclaw.local.yaml` (ignorado pelo Git).
- Chaves devem vir de variaveis de ambiente (`NVIDIA_API_KEY_1/2/3` ou variaveis locais equivalentes).
- Nao commitar `osint.md`, relatorios privados, `.env*` ou arquivos com credenciais.

## Pipeline de seguranca

O repositorio usa GitHub Actions para:

- CodeQL (SAST) para Python e Go.
- Gitleaks (segredos).
- OSV Scanner (dependencias/manifestos).
- Dependency Review em pull requests.
- OpenSSF Scorecard (postura de supply chain).

## Dependabot

O Dependabot esta configurado para:

- GitHub Actions (`/`)
- Python/pip (`/`)
- Go modules (`/cmd/osintclaw-go`)

## Resposta a incidentes

Se um segredo for exposto:

1. Revogar/rotacionar a credencial imediatamente.
2. Remover o segredo do codigo/configuracao.
3. Reescrever historico Git apenas se necessario e com cuidado.
4. Registrar acoes em log interno seguro (sem copiar o segredo).

## Relato de vulnerabilidades

Para relatos de seguranca, evite abrir issue publica com detalhes exploraveis. Prefira contato privado com o mantenedor.
