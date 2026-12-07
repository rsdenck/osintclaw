# OSINTClaw

OSINTClaw is a framework of AI agents for authorized defensive OSINT. It follows the same local-first, tool-using agent model as NemoClaw and ZeroClaw, but its focus is intelligence collection, correlation, exposure monitoring, dark/deep web cyber reporting, and evidence-ready output before an issue becomes an incident.

OSINTClaw is not a fork of NemoClaw or ZeroClaw. It is an independent agent project specialized for defensive OSINT through its system prompt, skills, collection tools, correlation rules, and reporting workflow.

## Scope

- Authorized asset inventory (DNS / domains / infrastructure owned by the company)
- Passive recon and certificate transparency review
- Dependency and image exposure review (SBOM + Trivy workflow)
- Vulnerability correlation (OSV, vendor advisories, CISA KEV, FIRST EPSS)
- Monitoring sources for situational awareness (public feeds, Telegram channels/groups read-only, Tor/onion and ZeroNet reachability when configured)
- Dark/deep web cyber intelligence from public ransomware leak-site indexes
- Agent planning and reasoning over collected evidence
- Report generation for the Denck Security workspace (`/security/osintclaw`)

## Agent framework

OSINTClaw is organized as a framework of specialized agents that coordinate an observe, plan, collect, correlate, and report loop:

1. Observe configured authorized scope and monitoring sources.
2. Plan collection steps and select the minimum tools needed.
3. Collect public or authorized signals with deterministic collectors.
4. Correlate findings with vulnerability intelligence and asset context.
5. Produce an evidence-ready report and request approval before any sensitive action.

The agent must remain supervised by default. It must not exploit, brute force, bypass access controls, contact targets, or interact with monitored communities.

## Relationship to NemoClaw and ZeroClaw

- Same category: local-first, tool-using, provider-configurable AI agent runtime.
- Different specialization: OSINT collection, correlation, and defensive reporting.
- No source code, model weights, or branding from NemoClaw or ZeroClaw are included.
- Specialization is expressed through `prompts/osintclaw_system.md`, collector tools, correlation logic, and evaluation data.

## Safety and operating rules

- Local execution. No automatic exploitation.
- No credential, token, or private key is stored in this repository.
- Telegram integration is read-only monitoring (`tg` CLI). OSINTClaw must never post, reply, or contact groups/channels.
- Only monitor assets and communities relevant to authorized defensive scope.
- The agent must cite sources and separate facts from inferences.
- High-impact actions require explicit operator approval.

## Architecture

- `src/osintclaw/agents/` agent framework (`planner`, `darkweb`, base contracts)
- `src/osintclaw/` Python agent core (collectors, analyzers, reporters)
- `cmd/osintclaw-go/` Go helper for fast HTTP collection
- `prompts/osintclaw_system.md` agent identity, scope, and operating policy
- `src/osintclaw/collectors/darkweb_cyber.py` public dark/deep web leak-site intelligence
- `configs/osintclaw.example.yaml` configuration template
- `scripts/` operational scripts
- `reports/` generated reports (local)

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp configs/osintclaw.example.yaml configs/osintclaw.local.yaml
# fill local config (never commit it)
python -m osintclaw.run --config configs/osintclaw.local.yaml
```

## NVIDIA API keys

OSINTClaw uses NVIDIA-hosted inference. Configure keys via environment variables or local YAML only:

```yaml
nvidia:
  base_url: https://integrate.api.nvidia.com/v1
  model: nvidia/llama-3.1-nemotron-70b-instruct
  api_keys:
    - ${NVIDIA_API_KEY_1}
    - ${NVIDIA_API_KEY_2}
    - ${NVIDIA_API_KEY_3}
```

## Training and specialization

OSINTClaw is specialized for OSINT through its system prompt, agent roles, collection skills, correlation rules, and evaluation set. Model weights and any fine-tuning datasets must be stored outside this repository. The inference layer uses NVIDIA providers with key rotation configured locally.

## Output

The pipeline writes:

- `reports/latest.json` machine-readable report
- `reports/latest.md` human-readable report

The Denck site exposes the report at `/security/osintclaw` without changing `/security/cve`.
