from __future__ import annotations

import argparse
import json
from pathlib import Path

from .agents.base import AgentContext
from .agents.darkweb import DarkWebAgent
from .agents.planner import PlannerAgent
from .analyzers.correlate import summarize
from .analyzers.vulners_metrics import enrich_items as enrich_vulners_items
from .collectors.cisa_kev import collect as collect_cisa_kev
from .collectors.dns_inventory import collect as collect_dns
from .collectors.myrecon import collect as collect_myrecon
from .collectors.nvd_recent import collect as collect_nvd
from .collectors.onion_tor import collect as collect_onion
from .collectors.surface_watch import collect as collect_surface
from .collectors.telegram_readonly import collect as collect_telegram
from .collectors.vulners_intel import collect as collect_vulners
from .collectors.zeronet import collect as collect_zeronet
from .config import load_config
from .reporters.json_report import now_iso, write_report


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
    if sources.get("nvd_recent", True):
        n = cfg.raw.get("nvd", {})
        results["nvd_recent"] = collect_nvd(
            days=int(n.get("days", 7)),
            limit=int(n.get("limit", 30)),
            watchlist=n.get("watchlist"),
        )
    if sources.get("surface_watch", True):
        sw = cfg.raw.get("surface", {})
        results["surface_watch"] = collect_surface(
            targets=sw.get("targets"), timeout=int(sw.get("timeout", 12))
        )

    if sources.get("vulners", False) and cfg.vulners.enabled:
        v = collect_vulners(
            api_key=cfg.vulners.api_key,
            queries=cfg.vulners.queries,
            limit=cfg.vulners.limit,
            timeout=cfg.vulners.timeout,
        )
        if v.get("items"):
            v["items"] = enrich_vulners_items(v["items"])
        results["vulners"] = v
    if sources.get("telegram_readonly", False) and cfg.telegram.get("enabled", False):
        results["telegram_readonly"] = collect_telegram(
            tg_bin=cfg.telegram.get("tg_bin", "tg"),
            max_chats=int(cfg.telegram.get("max_chats", 30)),
            max_messages_per_chat=int(cfg.telegram.get("max_messages_per_chat", 30)),
            include_only=cfg.telegram.get("threat_channels", []),
        )

    if sources.get("tor_onion", False):
        targets = cfg.raw.get("tor", {}).get("targets")
        results["onion_tor"] = collect_onion(
            targets=targets, timeout=int(cfg.raw.get("tor", {}).get("timeout", 25))
        )

    if sources.get("zeronet", False):
        z = cfg.raw.get("zeronet", {})
        results["zeronet"] = collect_zeronet(
            base_url=z.get("base_url", "http://127.0.0.1:43110"),
            targets=z.get("targets"),
            timeout=int(z.get("timeout", 10)),
        )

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
            "Threat-channel collection is read-only and only for explicitly configured channels.",
            "Confirm asset ownership before treating a name as in-scope.",
        ],
    }

    out_json = Path(cfg.report.get("output_json", "reports/latest.json"))
    write_report(out_json, payload)

    # markdown
    out_md = Path(cfg.report.get("output_md", "reports/latest.md"))
    out_md.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# OSINTClaw Report",
        "",
        f"- Generated: {payload['generatedAt']}",
        f"- Workspace: {payload['workspace'].get('name')}",
        f"- Domains: {', '.join(domains) if domains else '-'}",
        "",
        "## Highlights",
    ]
    for h in summary.get("highlights", []):
        lines.append(f"- [{h.get('severity', 'info')}] {h.get('title')}: {h.get('detail', '')}")
    if not summary.get("highlights"):
        lines.append("- No highlights")
    lines += ["", "## Counts"]
    for k, v in summary.get("counts", {}).items():
        lines.append(f"- {k}: {v}")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

    publish = cfg.report.get("publish_copy_json")
    if publish:
        allowed_sources = {
            "cisa_kev",
            "nvd_recent",
            "darkweb_cyber",
            "tor_onion",
            "zeronet",
            "surface_watch",
            "vulners",
        }
        public_counts = {
            k: v
            for k, v in summary.get("counts", {}).items()
            if k not in {"domains", "telegram_chats", "myrecon_items"}
        }
        public_highlights = [
            h for h in summary.get("highlights", []) if h.get("type") not in {"telegram", "dns"}
        ]
        public_results = {k: v for k, v in results.items() if k in allowed_sources}
        # redact forbidden public strings
        import re

        def _redact(obj):
            if isinstance(obj, str):
                r = obj
                for pat, rep in [
                    (r"(?i)\bnvidia\b", "Fornecedor A"),
                    (r"(?i)\btelegram\b", "Canal monitorado"),
                    (r"(?i)\blegion\b", "[redacted]"),
                    (r"(?i)denck\.pro", "dominio-autorizado"),
                    (r"(?i)denck\.tech", "dominio-autorizado"),
                ]:
                    r = re.sub(pat, rep, r)
                return r
            if isinstance(obj, list):
                return [_redact(x) for x in obj]
            if isinstance(obj, dict):
                return {k: _redact(v) for k, v in obj.items()}
            return obj

        public_results = _redact(public_results)
        public_highlights = _redact(public_highlights)
        public_counts = _redact(public_counts)
        public_payload = {
            "name": payload["name"],
            "version": payload["version"],
            "generatedAt": payload["generatedAt"],
            "workspace": {
                "name": cfg.workspace.get("name"),
                "owner": cfg.workspace.get("owner"),
            },
            "sources": {k: bool(v) for k, v in sources.items() if k in allowed_sources},
            "agents": {
                "planner": {
                    "agent": "planner",
                    "mode": "supervised",
                    "selected_sources": sorted(
                        k for k, v in sources.items() if v and k in allowed_sources
                    ),
                },
                "darkweb": {"name": "darkweb", "role": "public cyber leak-site intelligence"},
            },
            "summary": {
                "highlights": public_highlights,
                "counts": public_counts,
            },
            "results": public_results,
            "notes": [
                "Defensive OSINT agent framework. Read-only public collection.",
                "No private inventory, no personal chats, no claim URLs and no personal data are published.",
                "Confirm ownership and scope before treating a finding as actionable.",
            ],
        }
        pub = Path(publish)
        pub.parent.mkdir(parents=True, exist_ok=True)
        pub.write_text(json.dumps(public_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    print(str(out_json))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
