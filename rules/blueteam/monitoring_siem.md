# Monitoring and SIEM

## Cobertura minima
- Autenticacao (AD/IdP/SSO/VPN), EDR, firewall, DNS, proxy, WAF, cloud audit, endpoint, servidores, apps criticos.

## Checks
- Fonte critica sem log -> lacuna alta.
- Relogio/NTP fora de sync -> compromete investigacao.
- Log sem retencao adequada -> ajustar.
- Sem alertas para brute force/MFA fatigue/impossible travel -> criar.
- Sem normalizacao de campos chave (user, src_ip, host, action) -> corrigir.

## Alertas prioritarios
- Login admin fora do padrao.
- Criacao de conta privilegiada.
- Desativacao de EDR/logging.
- Exfiltracao/DNS tunneling.
- Execucao de ransomware patterns.
