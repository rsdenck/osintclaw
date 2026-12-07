from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import load_config
from .collectors.dns_inventory import collect as collect_dns
from .collectors.myrecon import collect as collect_myrecon
from .collectors.cisa_kev import collect as collect_cisa_kev
from .collectors.telegram_readonly import collect as collect_telegram
from .collectors.onion_tor import collect as collect_onion
from .collectors.zeronet import collect as collect_zeronet
from .agents.base import AgentContext
from .agents.planner import PlannerAgent
from .agents.darkweb import DarkWebAgent
from .analyzers.correlate import summarize
from .reporters.json_report import write_report, now_iso


def main() -> int:
    ap = argparse.ArgumentParser(description="OSINTClaw local runner")
    ap.add_argument("--config", required=True, help="Path to YAML config")
    args = ap.parse_args()

    cfg = load_config(args.config)
    domains = cfg.workspace.get("authorized_domains", [])
    sources = cfg.sources
    context = AgentContext(config=cfg)
    planner = PlannerAgent().run(context)

    results: dict[str, object] = {}
    if sources.get("dns_inventory", True):
        results["dns_inventory"] = collect_dns(domains)
    if sources.get("myrecon", True):
        results["myrecon"] = collect_myrecon(limit=20)
    if sources.get("cisa_kev", True):
        results["cisa_kev"] = collect_cisa_kev(limit=20)
    if sources.get("telegram_readonly", False) and cfg.telegram.get("enabled", False):
        results["telegram_readonly"] = collect_telegram(
            tg_bin=cfg.telegram.get("tg_bin", "tg"),
            max_chats=int(cfg.telegram.get("max_chats", 30)),
            max_messages_per_chat=int(cfg.telegram.get("max_messages_per_chat", 30)),
        )

    if sources.get("tor_onion", False):
        targets = cfg.raw.get("tor", {}).get("targets")
        results["onion_tor"] = collect_onion(targets=targets, timeout=int(cfg.raw.get("tor", {}).get("timeout", 25)))

    if sources.get("zeronet", False):
        z = cfg.raw.get("zeronet", {})
        results["zeronet"] = collect_zeronet(base_url=z.get("base_url", "http://127.0.0.1:43110"), targets=z.get("targets"), timeout=int(z.get("timeout", 10)))

    context.results = results
    if sources.get("darkweb_cyber", False):
        results["darkweb_cyber"] = DarkWebAgent().run(context)

    summary = summarize(results)
    payload = {
        "name": "osintclaw",
        "version": "0.1.0",
        "generatedAt": now_iso(),
        "workspace": {
            "name": cfg.workspace.get("name"),
            "owner": cfg.workspace.get("owner"),
            "authorized_domains": domains,
        },
        "sources": {k: bool(v) for k, v in sources.items()},
        "agents": {
            "planner": planner,
            "darkweb": {"name": "darkweb", "role": "public cyber leak-site intelligence"},
        },
        "summary": summary,
        "results": results,
        "notes": [
            "Local defensive OSINT workspace. Read-only collection.",
            "Telegram collection is read-only and never sends messages.",
            "Confirm asset ownership before treating a name as in-scope.",
        ],
    }

    out_json = Path(cfg.report.get("output_json", "reports/latest.json"))
    write_report(out_json, payload)

    # markdown
    out_md = Path(cfg.report.get("output_md", "reports/latest.md"))
    out_md.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# OSINTClaw Report",
        f"",
        f"- Generated: {payload['generatedAt']}",
        f"- Workspace: {payload['workspace'].get('name')}",
        f"- Domains: {', '.join(domains) if domains else '-'}",
        f"",
        f"## Highlights",
    ]
    for h in summary.get("highlights", []):
        lines.append(f"- [{h.get('severity','info')}] {h.get('title')}: {h.get('detail','')}")
    if not summary.get("highlights"):
        lines.append("- No highlights")
    lines += ["", "## Counts"]
    for k, v in summary.get("counts", {}).items():
        lines.append(f"- {k}: {v}")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

    publish = cfg.report.get("publish_copy_json")
    if publish:
        pub = Path(publish)
        pub.parent.mkdir(parents=True, exist_ok=True)
        pub.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    print(str(out_json))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
