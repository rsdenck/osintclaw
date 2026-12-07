# OSINTClaw Ruleset

Conjunto de regras operacionais do OSINTClaw para coleta, correlacao, validacao e reporte defensivo. O objetivo e cobrir OSINT e Blue Team com foco em ativos autorizados, inteligencia publica e resposta defensiva.

## Principios

- Legalidade e escopo autorizado primeiro.
- Coleta passiva por padrao; qualquer acao ativa de alto impacto exige aprovacao.
- Evidencia antes de conclusao: separar fato, inferencia e hipotese.
- Minimizacao de dados: nao coletar nem publicar dados pessoais desnecessarios.
- Sem exploracao, sem brute force, sem bypass, sem interacao com atores.
- Reporte acionavel: risco, impacto, evidencia, confianca e recomendacao.

## Estrutura

### OSINT
- `osint/00-principles.md` - principios e limites de OSINT defensivo
- `osint/domains_dns.md` - dominios, DNS, subdominios e certificados
- `osint/network_infra.md` - IP, ASN, portas expostas publicamente, servicos e banners
- `osint/web_surface.md` - superficie web, APIs, arquivos, archive e metadados
- `osint/vuln_intel.md` - CVE, CISA KEV, EPSS, advisories e correlacao
- `osint/darkweb_threat_intel.md` - inteligencia publica de leak sites/ransomware e indicadores
- `osint/brand_phishing.md` - typosquat, impersonacao, phishing e abuso de marca
- `osint/supply_chain.md` - SBOM, dependencias, pacotes, imagens e supply chain
- `osint/social_public.md` - monitoramento publico de perfis/canais oficiais e ameacas (sem doxxing)
- `osint/reporting_evidence.md` - evidencia, confianca, IOC e formato de reporte

### Blue Team
- `blueteam/00-principles.md` - principios de defesa e operacao
- `blueteam/monitoring_siem.md` - logs, SIEM, telemetria e cobertura
- `blueteam/detection_engineering.md` - regras de deteccao, testes e tuning
- `blueteam/incident_response.md` - resposta a incidentes e contenção
- `blueteam/threat_hunting.md` - hunting baseado em hipotese e inteligencia
- `blueteam/vulnerability_management.md` - priorizacao, patching e excecoes
- `blueteam/hardening.md` - hardening de sistemas, apps e infraestrutura
- `blueteam/identity_access.md` - IAM, MFA, privilegio minimo e sessoes
- `blueteam/network_defense.md` - segmentacao, firewall, DNS, WAF e egress
- `blueteam/endpoint_malware.md` - EDR, antimalware, isolamento e analise segura
- `blueteam/cloud_security.md` - cloud, IAM, storage, workloads e postura
- `blueteam/email_security.md` - phishing, SPF/DKIM/DMARC e protecao de mailbox
- `blueteam/backup_recovery.md` - backup, restore, resiliencia e ransomware
- `blueteam/soc_operations.md` - triagem, SLA, escalonamento e metricas

### Compliance e transversal
- `compliance/legal_ethics.md` - limites legais, eticos e autorizacao
- `compliance/data_handling.md` - classificacao, retencao e minimizacao de dados
- `compliance/severity_matrix.md` - severidade, confianca e prioridade
- `ruleset.yaml` - indice machine-readable

## Uso

1. Carregar `compliance/legal_ethics.md` e `osint/00-principles.md` antes de qualquer coleta.
2. Selecionar regras por fonte/segmento.
3. Registrar evidencia e confianca por achado.
4. Gerar relatorio com acoes defensivas priorizadas.
