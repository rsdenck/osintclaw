# Email Security

## Regras
- SPF, DKIM e DMARC configurados.
- Anti-phishing/anti-malware.
- Protecao contra lookalike domains.
- Banner para emails externos.

## Checks
- DMARC none sem plano -> elevar maturidade.
- Mailbox comprometida -> revogar sessoes, reset, revisar regras.
- Campanha phishing -> bloquear dominios/URLs e alertar usuarios.
