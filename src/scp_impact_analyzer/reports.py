"""Write a Result as Markdown or JSON."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from . import __version__
from .evaluate import Finding, Result, Severity


def _location(finding: Finding) -> str:
    if finding.line:
        return f"{finding.file}:{finding.line}"
    return finding.file or finding.policy_address


def to_markdown(result: Result) -> str:
    scanned = (
        f"Scanned {result.policies} identity policies ({result.statements} Allow statements) "
        f"against {result.scp_statements} SCP Deny statements."
    )
    lines = ["# SCP impact report", ""]
    lines += [
        scanned,
        "",
        "| Severity | Findings |",
        "|---|---|",
    ]
    for sev in Severity:
        lines.append(f"| {sev.value} | {result.count(sev)} |")
    lines.append("")
    if not result.findings:
        lines += ["No conflicts found.", ""]
    for sev in Severity:
        group = [f for f in result.findings if f.severity is sev]
        if not group:
            continue
        lines += [f"## {sev.value}", ""]
        for f in group:
            kind = "may block (conditional)" if f.conditional else "blocks"
            lines += [
                f"### `{f.rule_id}` {kind} `{f.policy}` / `{f.statement}`",
                "",
                f"- Source: `{_location(f)}` (`{f.policy_address}`)",
                f"- Principals: {', '.join(f'`{p}`' for p in f.principals)}",
                f"- Actions: {', '.join(f'`{a}`' for a in f.actions)}",
                f"- Resources: {', '.join(f'`{r}`' for r in f.resources)}",
            ]
            lines += [f"- Note: {n}" for n in f.notes]
            lines.append("")
    if result.exemptions:
        lines += [
            "## Exempt by condition",
            "",
            "These SCP statements overlap with the policies, but a Deny condition never holds",
            "for the principal. The JSON report lists every pair.",
            "",
            "| SCP statement | Principal | Policy statements | Reason |",
            "|---|---|---|---|",
        ]
        grouped: dict[tuple[str, str], list[str]] = {}
        reasons: dict[tuple[str, str], str] = {}
        for e in result.exemptions:
            key = (f"{e.scp}/{e.scp_sid}", e.principal)
            grouped.setdefault(key, []).append(f"{e.policy_address}/{e.statement}")
            reasons.setdefault(key, e.reason)
        for (rule, principal), stmts in grouped.items():
            lines.append(
                f"| `{rule}` | `{principal}` | {len(stmts)} | {reasons[(rule, principal)]} |"
            )
        lines.append("")
    if result.skipped:
        lines += ["## Not analyzed", ""]
        lines += [f"- {s}" for s in result.skipped]
        lines.append("")
    return "\n".join(lines)


def to_json(result: Result) -> str:
    data: dict[str, Any] = {
        "tool": {"name": "scp-impact-analyzer", "version": __version__},
        "summary": {
            "policies": result.policies,
            "allow_statements": result.statements,
            "scp_deny_statements": result.scp_statements,
            **{sev.value.lower(): result.count(sev) for sev in Severity},
        },
        "findings": [{"rule_id": f.rule_id, **asdict(f)} for f in result.findings],
        "exemptions": [asdict(e) for e in result.exemptions],
        "not_analyzed": result.skipped,
    }
    return json.dumps(data, indent=2) + "\n"


RENDERERS = {"markdown": to_markdown, "json": to_json}
