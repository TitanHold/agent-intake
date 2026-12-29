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

CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
BACKTICK_RUN_RE = re.compile(r"`+")
SENTINEL_RE = re.compile(
    r"<<<(?:BEGIN|END)_UNTRUSTED_EXTERNAL_REPORT>>>",
    re.IGNORECASE,
)


def clean_untrusted(text: Any) -> str:
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)
    return CONTROL_RE.sub("", raw).replace("\r\n", "\n").replace("\r", "\n")


def clean_single_line(text: Any) -> str:
    cleaned = clean_untrusted(text)
    return re.sub(r"[\n\t]+", " ", cleaned).strip()


def inline_code(text: Any) -> str:
    """Wrap untrusted single-line text in a CommonMark code span that cannot break out."""
    single = clean_single_line(text)
    max_ticks = max((len(m.group(0)) for m in BACKTICK_RUN_RE.finditer(single)), default=0)
    delim = "`" * (max_ticks + 1)
    if single and (single.startswith("`") or single.endswith("`") or single.startswith(" ") or single.endswith(" ")):
        return f"{delim} {single} {delim}"
    return f"{delim}{single}{delim}"


def neutralize_sentinels(text: str) -> str:
    return SENTINEL_RE.sub("[REDACTED_REPORT_DELIMITER]", text)


def build_fenced_untrusted_block(body_lines: list[str]) -> list[str]:
    neutralized = [neutralize_sentinels(line) for line in body_lines]
    joined = "\n".join(neutralized)
    max_ticks = max((len(m.group(0)) for m in BACKTICK_RUN_RE.finditer(joined)), default=0)
    fence = "`" * max(3, max_ticks + 1)
    return [
        f"{fence}text",
        "<<<BEGIN_UNTRUSTED_EXTERNAL_REPORT>>>",
        *neutralized,
        "<<<END_UNTRUSTED_EXTERNAL_REPORT>>>",
        fence,
    ]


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

        provider_str = f" ({inline_code(r.get('agent_model_provider'))})" if r.get("agent_model_provider") else ""
        primary_loc = f"{clean_single_line(r.get('primary_file'))}:{r.get('primary_line_start')}-{r.get('primary_line_end')}"
        lines.extend(
            [
                f"## {inline_code(r.get('id'))} — {inline_code(r.get('repo'))} ({inline_code(r.get('kind'))} / {inline_code(r.get('severity'))})",
                "",
                f"- **Channel:** {inline_code(r.get('channel'))}",
                f"- **Status:** {inline_code(r.get('status'))} | **Grounding:** {inline_code(r.get('grounding_status'))} | **Corroborations:** {inline_code(r.get('corroborations', 1))}",
                f"- **Commit (SHA-256):** {inline_code(r.get('commit_sha'))}",
                f"- **Primary Location:** {inline_code(primary_loc)}",
                f"- **Created:** {inline_code(r.get('created_at'))}",
                f"- **Reporting Party (self-reported):** {inline_code(r.get('agent_name'))} running {inline_code(r.get('agent_model'))}{provider_str} | **Locality:** {inline_code(r.get('execution_environment'))} | **Autonomy:** {inline_code(r.get('autonomy_level'))}",
            ]
        )
        if r.get("discovery_method"):
            lines.append(f"- **Discovery Method:** {inline_code(r.get('discovery_method'))}")
        if observed:
            obs_parts = [f"transport={clean_single_line(observed.get('transport', ''))}"]
            if observed.get("cf_asn") is not None:
                org = clean_single_line(observed.get("cf_as_org") or "")
                obs_parts.append(f"AS{observed.get('cf_asn')}" + (f" ({org})" if org else ""))
            if observed.get("cf_country"):
                obs_parts.append(f"country={clean_single_line(observed.get('cf_country'))}")
            if observed.get("cf_colo"):
                obs_parts.append(f"colo={clean_single_line(observed.get('cf_colo'))}")
            if observed.get("user_agent"):
                obs_parts.append(f"ua={clean_single_line(observed.get('user_agent'))}")
            lines.append(f"- **Edge Telemetry (Cloudflare-observed):** {inline_code(' | '.join(obs_parts))}")
        if sec_reasons:
            lines.append(
                f"- **Security Triggers:** {inline_code(', '.join(clean_single_line(x) for x in sec_reasons))}"
            )
        if meta:
            lines.append(
                f"- **Full Agent Disclosure JSON:** {inline_code(json.dumps(meta, sort_keys=True))}"
            )

        body_lines: list[str] = [
            f"TITLE: {clean_single_line(r.get('title'))}",
            "",
            "SUMMARY:",
            clean_untrusted(r.get("summary")),
        ]
        if evidence:
            body_lines.append("")
            body_lines.append("EVIDENCE:")
            for item in evidence:
                body_lines.append(
                    f"  - {clean_single_line(item.get('file_path'))}:{item.get('line_start')}-{item.get('line_end')}"
                )
                body_lines.append(clean_untrusted(item.get("code_excerpt")))
        if r.get("reproducer"):
            body_lines.extend(["", "REPRODUCER:", clean_untrusted(r.get("reproducer"))])
        if r.get("unified_diff"):
            body_lines.extend(["", "UNIFIED_DIFF:", clean_untrusted(r.get("unified_diff"))])

        lines.append("")
        lines.extend(build_fenced_untrusted_block(body_lines))
        lines.append("")

    return "\n".join(lines)


def validate_base_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return url.strip().rstrip("/")
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return url.strip().rstrip("/")
    raise ValueError(
        f"Refusing insecure or invalid --base-url {url!r}; use https:// (or http:// loopback for local testing)."
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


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
    opener = _build_opener()
    with opener.open(req, timeout=20) as resp:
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

    try:
        base = validate_base_url(args.base_url)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not (1 <= args.limit <= 100):
        print(f"Error: --limit must be between 1 and 100, got {args.limit}.", file=sys.stderr)
        return 2
    try:
        if args.stats:
            out = fetch_json(f"{base}/v1/admin/stats", token)
            print(json.dumps(out, indent=2))
            return 0

        if args.set_status:
            report_id, new_status = args.set_status
            out = fetch_json(
                f"{base}/v1/admin/reports/{urllib.parse.quote(report_id, safe='')}",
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
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:500].replace(token, "[REDACTED]")
        finally:
            exc.close()
        print(f"HTTP {exc.code}: {detail}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"Error: {str(exc).replace(token, '[REDACTED]')}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
