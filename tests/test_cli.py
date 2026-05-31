"""End-to-end runs of the CLI on the fixtures, with the Control Tower SCP examples."""

from pathlib import Path

import pytest

from scp_impact_analyzer.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def test_markdown_and_sarif_files(
    capsys: pytest.CaptureFixture[str], fixtures: Path, control_tower: Path, tmp_path: Path
) -> None:
    md = tmp_path / "report.md"
    code = main(
        [
            str(fixtures / "workload"),
            "--scp",
            str(control_tower),
            "--scp",
            str(fixtures / "scps" / "tricky.json"),
            "-o",
            str(md),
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
