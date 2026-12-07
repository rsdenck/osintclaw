# Release

## Estrategia

- Branch principal: `main`.
- Branches de trabalho: `feat/*`, `fix/*`, `chore/*`.
- Commits: Conventional Commits.
- Tags de release: `vX.Y.Z` (ou pre-release `vX.Y.Z-rc.1`).

## Fluxo de release

1. Garantir que o CI e os checks de seguranca estejam verdes na branch/PR.
2. Atualizar versao (quando aplicavel) e documentacao.
3. Criar tag assinada/local padrao:

```bash
git tag v0.1.1
git push origin v0.1.1
```

4. O workflow `Release` (`.github/workflows/release.yml`) sera disparado pela tag e ira:
   - buildar pacote Python (`dist/*.whl`, `dist/*.tar.gz`)
   - buildar binarios Go (linux amd64/arm64)
   - gerar `SHA256SUMS.txt`
   - gerar attestacao de provenance
   - criar GitHub Release com artefatos e notas geradas

## Publicacao opcional no PyPI

O pipeline atual nao publica automaticamente no PyPI. Para habilitar no futuro:

- configurar Trusted Publishing no PyPI
- adicionar job com `pypa/gh-action-pypi-publish` pinado por SHA
- usar ambiente protegido no GitHub (`environment`) e aprovacao manual

## Rollback

- Se release estiver com problema, publicar nova tag de correcao (`patch`).
- Evitar reescrever tags publicas.
- Se necessario, marcar release como pre-release ou despublicar artefato com cuidado.
