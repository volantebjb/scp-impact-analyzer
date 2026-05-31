"""Write a Result as Markdown, JSON or SARIF 2.1.0."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from . import __version__
from .evaluate import Finding, Result, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
# GitHub code scanning sorts by this number (0.0 to 10.0)
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
}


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


def to_sarif(result: Result) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in result.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f"ScpDeny{len(rules) + 1}",
                "shortDescription": {"text": f"Blocked by SCP {f.scp}, statement {f.scp_sid}"},
                "helpUri": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html",
                "properties": {"tags": ["security", "iam", "scp"]},
            }
        rule = rules[f.rule_id]
        # A rule's severity is the worst of its results
        current = rule["properties"].get("security-severity", "0")
        if float(_SECURITY_SEVERITY[f.severity]) > float(current):
            rule["properties"]["security-severity"] = _SECURITY_SEVERITY[f.severity]
        verb = "may block" if f.conditional else "blocks"
        message = (
            f"[{f.severity.value}] SCP {f.rule_id} {verb} {', '.join(f.actions)} "
            f"allowed by {f.policy_address} ({f.statement}) for {', '.join(f.principals)}."
        )
        if f.notes:
            message += " " + " ".join(f.notes)
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.file or "unknown"},
                "region": {"startLine": f.line or 1},
            },
            "logicalLocations": [{"fullyQualifiedName": f.policy_address, "kind": "resource"}],
        }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": message},
                "locations": [location],
                "partialFingerprints": {
                    "scpImpact/v1": f"{f.rule_id}|{f.policy_address}|{f.statement}"
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "scp-impact-analyzer",
                        "version": __version__,
                        "informationUri": "https://github.com/volantebjb/scp-impact-analyzer",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


RENDERERS = {"markdown": to_markdown, "json": to_json, "sarif": to_sarif}
