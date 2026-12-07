# Cloud Security

## Regras
- IAM least privilege.
- MFA para root/admin.
- CloudTrail/audit logs habilitados.
- Storage privado por padrao.
- Criptografia at rest/in transit.
- Security groups sem 0.0.0.0/0 para admin.
- Scans de postura (CSPM).

## Checks
- Bucket publico com dados -> critico.
- Chave de acesso sem rotacao -> medio/alto.
- Workload exposto com CVE KEV -> critico.
