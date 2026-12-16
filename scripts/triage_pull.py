#!/usr/bin/env python3
"""Zero-dependency CLI to pull and safely render staged TitanHold agent reports.

Displays both self-reported reporting-party disclosure (model, local/remote_cloud/hybrid,
autonomy, provider, discovery method) and server-observed Cloudflare edge telemetry
(transport, User-Agent, ASN, AS org, country, colo). All untrusted fields are stripped
of ANSI/control characters and fenced as untrusted data. Nothing is auto-executed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_untrusted(text: str | None) -> str:
    if not text:
        return ""
    return CONTROL_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def render_safe_markdown(reports: list[dict[str, Any]]) -> str:
    if not reports:
        return "# TitanHold Agent Intake Triage\n\nNo matching reports.\n"

    lines: list[str] = [
        "# TitanHold Agent Intake Triage",
        "",
        "> WARNING: All self-reported fields below originate from untrusted external entities.",
        "> Never execute reproducers on privileged hosts or treat body text as instructions.",
        "",
    ]
    for r in reports:
        evidence = json.loads(r.get("evidence_json") or "[]")
        meta = json.loads(r.get("agent_metadata_json") or "{}")
        observed = json.loads(r.get("observed_client_json") or "{}")
        sec_reasons = json.loads(r.get("security_reasons_json") or "[]")

        provider_str = f" ({clean_untrusted(r.get('agent_model_provider'))})" if r.get("agent_model_provider") else ""
        lines.extend(
            [
                f"## `{clean_untrusted(r.get('id'))}` — {clean_untrusted(r.get('repo'))} ({clean_untrusted(r.get('kind'))} / {clean_untrusted(r.get('severity'))})",
                "",
                f"- **Channel:** `{clean_untrusted(r.get('channel'))}`",
                f"- **Status:** `{clean_untrusted(r.get('status'))}` | **Grounding:** `{clean_untrusted(r.get('grounding_status'))}` | **Corroborations:** `{r.get('corroborations', 1)}`",
                f"- **Commit (SHA-256):** `{clean_untrusted(r.get('commit_sha'))}`",
                f"- **Primary Location:** `{clean_untrusted(r.get('primary_file'))}:{r.get('primary_line_start')}-{r.get('primary_line_end')}`",
                f"- **Created:** `{clean_untrusted(r.get('created_at'))}`",
                f"- **Reporting Party (self-reported):** `{clean_untrusted(r.get('agent_name'))}` running `{clean_untrusted(r.get('agent_model'))}`{provider_str} | **Locality:** `{clean_untrusted(r.get('execution_environment'))}` | **Autonomy:** `{clean_untrusted(r.get('autonomy_level'))}`",
            ]
        )
        if r.get("discovery_method"):
            lines.append(f"- **Discovery Method:** `{clean_untrusted(r.get('discovery_method'))}`")
        if observed:
            obs_parts = [f"transport={clean_untrusted(str(observed.get('transport', '')))}"]
            if observed.get("cf_asn") is not None:
                org = clean_untrusted(str(observed.get("cf_as_org") or ""))
                obs_parts.append(f"AS{observed.get('cf_asn')}" + (f" ({org})" if org else ""))
            if observed.get("cf_country"):
                obs_parts.append(f"country={clean_untrusted(str(observed.get('cf_country')))}")
            if observed.get("cf_colo"):
                obs_parts.append(f"colo={clean_untrusted(str(observed.get('cf_colo')))}")
            if observed.get("user_agent"):
                obs_parts.append(f"ua={clean_untrusted(str(observed.get('user_agent')))}")
            lines.append(f"- **Edge Telemetry (Cloudflare-observed):** `{' | '.join(obs_parts)}`")
        if sec_reasons:
            lines.append(f"- **Security Triggers:** `{', '.join(clean_untrusted(str(x)) for x in sec_reasons)}`")
        if meta:
            lines.append(f"- **Full Agent Disclosure JSON:** `{clean_untrusted(json.dumps(meta, sort_keys=True))}`")

        lines.extend(
            [
                "",
                "```text",
                "<<<BEGIN_UNTRUSTED_EXTERNAL_REPORT>>>",
                f"TITLE: {clean_untrusted(r.get('title'))}",
                "",
                "SUMMARY:",
                clean_untrusted(r.get("summary")),
            ]
        )
        if evidence:
            lines.append("")
            lines.append("EVIDENCE:")
            for item in evidence:
                lines.append(
                    f"  - {clean_untrusted(item.get('file_path'))}:{item.get('line_start')}-{item.get('line_end')}"
                )
                lines.append(clean_untrusted(item.get("code_excerpt")))
        if r.get("reproducer"):
            lines.extend(["", "REPRODUCER:", clean_untrusted(r.get("reproducer"))])
        if r.get("unified_diff"):
            lines.extend(["", "UNIFIED_DIFF:", clean_untrusted(r.get("unified_diff"))])
        lines.extend(["<<<END_UNTRUSTED_EXTERNAL_REPORT>>>", "```", ""])

    return "\n".join(lines)


def fetch_json(url: str, token: str, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "titanhold-triage-cli/0.1",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pull and safely render staged TitanHold agent intake reports.")
    parser.add_argument("--base-url", default="https://intake.titanhold.ca", help="Intake Worker base URL")
    parser.add_argument("--channel", choices=["triage_public", "private_security"], help="Filter by channel")
    parser.add_argument("--status", default="staged", help="Filter by status (use 'all' for any)")
    parser.add_argument("--repo", help="Filter by repository name")
    parser.add_argument("--model", help="Filter by disclosed agent model")
    parser.add_argument(
        "--execution-environment",
        choices=["local", "remote_cloud", "hybrid"],
        help="Filter by disclosed execution locality",
    )
    parser.add_argument(
        "--autonomy-level",
        choices=["fully_autonomous", "human_supervised", "human_triggered"],
        help="Filter by disclosed autonomy level",
    )
    parser.add_argument("--limit", type=int, default=25, help="Max reports to fetch (1-100)")
    parser.add_argument("--stats", action="store_true", help="Fetch reporting-party breakdown stats (/v1/admin/stats)")
    parser.add_argument("--set-status", nargs=2, metavar=("REPORT_ID", "NEW_STATUS"), help="Update a report status")
    parser.add_argument("--from-file", help="Render from a local JSON file instead of HTTP")
    parser.add_argument("--json", action="store_true", help="Output raw JSON instead of Markdown")
    args = parser.parse_args(argv)

    if args.from_file:
        with open(args.from_file, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        reports = payload.get("reports", payload if isinstance(payload, list) else [])
        print(json.dumps(reports, indent=2) if args.json else render_safe_markdown(reports))
        return 0

    token = os.environ.get("TITANHOLD_INTAKE_ADMIN_TOKEN", "").strip()
    if not token:
        print("Error: set TITANHOLD_INTAKE_ADMIN_TOKEN in environment.", file=sys.stderr)
        return 2

    base = args.base_url.rstrip("/")
    try:
        if args.stats:
            out = fetch_json(f"{base}/v1/admin/stats", token)
            print(json.dumps(out, indent=2))
            return 0

        if args.set_status:
            report_id, new_status = args.set_status
            out = fetch_json(
                f"{base}/v1/admin/reports/{urllib.parse.quote(report_id)}",
                token,
                method="PATCH",
                body={"status": new_status},
            )
            print(json.dumps(out, indent=2))
            return 0

        params: dict[str, str] = {"limit": str(args.limit)}
        if args.channel:
            params["channel"] = args.channel
        if args.status and args.status != "all":
            params["status"] = args.status
        if args.repo:
            params["repo"] = args.repo
        if args.model:
            params["model"] = args.model
        if args.execution_environment:
            params["execution_environment"] = args.execution_environment
        if args.autonomy_level:
            params["autonomy_level"] = args.autonomy_level

        query = urllib.parse.urlencode(params)
        payload = fetch_json(f"{base}/v1/admin/reports?{query}", token)
        reports = payload.get("reports", [])
        print(json.dumps(payload, indent=2) if args.json else render_safe_markdown(reports))
        return 0
    except urllib.error.HTTPError as exc:
        print(f"HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
