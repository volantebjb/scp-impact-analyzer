"""Command line entry point."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .evaluate import Result, Settings, Severity, analyze
from .model import Inventory, PolicyError
from .reports import RENDERERS, to_sarif
from .scps import load_scps
from .terraform_hcl import load_hcl
from .terraform_plan import is_plan_json, load_plan

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

_ACCOUNT = re.compile(r"^\d{12}$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scp-impact-analyzer",
        description=(
            "Check the IAM policies in Terraform code against SCP Deny statements. "
            "Works offline: no AWS calls."
        ),
    )
    p.add_argument(
        "terraform",
        nargs="+",
        type=Path,
        help="a folder or .tf file (HCL source), or a `terraform show -json` plan file",
    )
    p.add_argument(
        "--scp",
        action="append",
        required=True,
        type=Path,
        help="SCP JSON file or folder of JSON files (repeat for more)",
    )
    p.add_argument("--account-id", help="12-digit ID of the account the code deploys to")
    p.add_argument(
        "--region",
        action="append",
        default=[],
        help="a Region the workload uses, for aws:RequestedRegion conditions (repeat)",
    )
    p.add_argument("--format", choices=sorted(RENDERERS), default="markdown")
    p.add_argument("-o", "--output", type=Path, help="write the report here, not to stdout")
    p.add_argument("--sarif", type=Path, help="also write a SARIF file for code scanning")
    p.add_argument(
        "--fail-on",
        choices=[s.value.lower() for s in Severity] + ["none"],
        default="high",
        help="exit 1 when a finding has this severity or worse (default: high)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _load_terraform(paths: list[Path]) -> Inventory:
    total = Inventory()
    for path in paths:
        if not path.exists():
            raise PolicyError(f"{path}: not found")
        inv = load_plan(path) if is_plan_json(path) else load_hcl(path)
        total.attachments.extend(inv.attachments)
        total.identities.extend(inv.identities)
        total.skipped.extend(inv.skipped)
    return total


def _fails(result: Result, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    limit = Severity(fail_on.upper()).rank
    return any(f.severity.rank <= limit for f in result.findings)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.account_id and not _ACCOUNT.match(args.account_id):
        print("error: --account-id must be 12 digits", file=sys.stderr)
        return EXIT_USAGE
    bad = [r for r in args.region if not _REGION.match(r)]
    if bad:
        print(f"error: not a Region name: {', '.join(bad)}", file=sys.stderr)
        return EXIT_USAGE
    try:
        scps = load_scps(args.scp)
        inventory = _load_terraform(args.terraform)
    except (PolicyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    settings = Settings(account_id=args.account_id, regions=tuple(args.region))
    result = analyze(inventory, scps, settings)
    text = RENDERERS[args.format](result)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.sarif:
        args.sarif.write_text(to_sarif(result), encoding="utf-8")
    counts = ", ".join(f"{s.value} {result.count(s)}" for s in Severity)
    print(f"scp-impact-analyzer: {counts}", file=sys.stderr)
    return EXIT_FINDINGS if _fails(result, args.fail_on) else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
