"""End-to-end runs of the CLI on the fixtures, with the Control Tower SCP examples."""

import json
from pathlib import Path
from typing import Any

import pytest

from scp_impact_analyzer.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def run_json(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, Any]]:
    code = main([*args, "--format", "json", "--fail-on", "none"])
    return code, json.loads(capsys.readouterr().out)


def findings(report: dict[str, Any]) -> dict[tuple[str, str], str]:
    return {(f["rule_id"], f["statement"]): f["severity"] for f in report["findings"]}


def test_control_tower_against_workload(
    capsys: pytest.CaptureFixture[str], fixtures: Path, control_tower: Path
) -> None:
    code, report = run_json(
        capsys,
        str(fixtures / "workload"),
        "--scp",
        str(control_tower),
        "--region",
        "us-east-1",
        "--region",
        "eu-west-1",
        "--account-id",
        "111122223333",
    )
    assert code == EXIT_OK
    got = findings(report)
    # Changing Control Tower roles: every allowed action and resource is denied
    assert got[("protect-iam-roles/GRIAMROLEPOLICY", "ManageControlTowerRoles")] == "CRITICAL"
    # A trail stop on "*" also hits the Control Tower trail
    assert got[("protect-cloudtrail/GRCLOUDTRAILENABLED", "StopAnyTrail")] == "HIGH"
    # eu-west-1 is outside the governed Regions: S3 breaks there
    assert got[("region-deny/GRREGIONDENY", "ReadWriteData")] == "HIGH"
    # Allowed only in us-east-1, so the Region deny never fires
    assert ("region-deny/GRREGIONDENY", "DescribeOnlyInHomeRegion") not in got
    # The policy attached to the Control Tower execution role is exempt for that role
    trail = next(
        f
        for f in report["findings"]
        if f["rule_id"] == "protect-cloudtrail/GRCLOUDTRAILENABLED"
        and f["statement"] == "EverythingButIam"
    )
    assert trail["principals"] == ["arn:aws:iam::111122223333:role/ci/deploy-pipeline"]
    exempt = {(e["scp"], e["principal"]) for e in report["exemptions"]}
    assert (
        "protect-cloudtrail",
        "arn:aws:iam::111122223333:role/AWSControlTowerExecution",
    ) in exempt
    # The service-linked role has "*" but SCPs never apply to it
    assert not any("linked" in f["policy_address"] for f in report["findings"])
    assert report["summary"]["critical"] == 1


def test_only_governed_region(
    capsys: pytest.CaptureFixture[str], fixtures: Path, control_tower: Path
) -> None:
    _, report = run_json(
        capsys,
        str(fixtures / "workload"),
        "--scp",
        str(control_tower / "region-deny.json"),
        "--region",
        "us-east-1",
    )
    # Every call stays in a governed Region, so the Region deny never fires
    assert report["findings"] == []
    assert report["exemptions"]


def test_plan_input(
    capsys: pytest.CaptureFixture[str], fixtures: Path, control_tower: Path
) -> None:
    _, report = run_json(
        capsys,
        str(fixtures / "plan" / "plan.json"),
        "--scp",
        str(control_tower),
        "--region",
        "eu-west-1",
    )
    got = findings(report)
    assert got[("protect-cloudtrail/GRCLOUDTRAILENABLED", "StopCtTrail")] == "CRITICAL"
    assert got[("region-deny/GRREGIONDENY", "WriteData")] == "CRITICAL"
    assert report["not_analyzed"] == ["aws_iam_policy.later: policy is only known after apply"]


def test_markdown_and_sarif_files(
    capsys: pytest.CaptureFixture[str], fixtures: Path, control_tower: Path, tmp_path: Path
) -> None:
    md = tmp_path / "report.md"
    sarif = tmp_path / "report.sarif"
    code = main(
        [
            str(fixtures / "workload"),
            "--scp",
            str(control_tower),
            "--scp",
            str(fixtures / "scps" / "tricky.json"),
            "-o",
            str(md),
            "--sarif",
            str(sarif),
        ]
    )
    assert code == EXIT_FINDINGS
    assert "CRITICAL 1" in capsys.readouterr().err
    text = md.read_text(encoding="utf-8")
    assert text.startswith("# SCP impact report")
    assert "## CRITICAL" in text
    assert "## Exempt by condition" in text
    assert "## Not analyzed" in text
    assert "may block (conditional)" in text

    doc = json.loads(sarif.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    levels = {r["level"] for r in run["results"]}
    assert levels <= {"error", "warning", "note"}
    first = run["results"][0]
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert all(
        float(r["properties"]["security-severity"]) > 0 for r in run["tool"]["driver"]["rules"]
    )


def test_no_findings_markdown(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_iam_policy" "p" {\n  name = "p"\n'
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject",'
        ' Resource = "*" }] })\n}\n',
        encoding="utf-8",
    )
    scp = tmp_path / "scp.json"
    scp.write_text(
        '{"Statement": [{"Effect": "Deny", "Action": "ec2:*", "Resource": "*"}]}', encoding="utf-8"
    )
    assert main([str(tf), "--scp", str(scp)]) == EXIT_OK
    assert "No conflicts found." in capsys.readouterr().out


@pytest.mark.parametrize("fail_on", ["critical", "low"])
def test_fail_on(fixtures: Path, control_tower: Path, fail_on: str, tmp_path: Path) -> None:
    out = tmp_path / "r.md"
    code = main(
        [
            str(fixtures / "workload"),
            "--scp",
            str(control_tower),
            "-o",
            str(out),
            "--fail-on",
            fail_on,
        ]
    )
    assert code == EXIT_FINDINGS


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--account-id", "123"], "12 digits"),
        (["--region", "mars-1"], "not a Region"),
        (["--scp", "missing.json"], "missing.json"),
    ],
)
def test_usage_errors(
    capsys: pytest.CaptureFixture[str],
    fixtures: Path,
    control_tower: Path,
    args: list[str],
    message: str,
) -> None:
    code = main([str(fixtures / "workload"), "--scp", str(control_tower), *args])
    assert code == EXIT_USAGE
    assert message in capsys.readouterr().err


def test_missing_terraform_path(
    capsys: pytest.CaptureFixture[str], control_tower: Path, tmp_path: Path
) -> None:
    assert main([str(tmp_path / "nope"), "--scp", str(control_tower)]) == EXIT_USAGE
    assert "not found" in capsys.readouterr().err
