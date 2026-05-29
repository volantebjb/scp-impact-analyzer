from pathlib import Path

from scp_impact_analyzer.model import IdentityKind, Inventory
from scp_impact_analyzer.terraform_hcl import load_hcl


def by_address(inv: Inventory) -> dict[str, list[str]]:
    return {a.policy.address: sorted(i.address for i in a.identities) for a in inv.attachments}


def test_workload_links(fixtures: Path) -> None:
    inv = load_hcl(fixtures / "workload")
    links = by_address(inv)
    assert links["aws_iam_role_policy.app_data"] == ["aws_iam_role.app"]
    assert links["aws_iam_policy.deploy"] == [
        "aws_iam_role.pipeline",
        "external.role.AWSControlTowerExecution",
    ]
    assert links["aws_iam_policy.unused"] == []
    # A group policy applies to the users in the group
    assert links["aws_iam_group_policy.ops_trail"] == ["aws_iam_user.ops"]
    assert links["aws_iam_role.linked.inline_policy[0]"] == ["aws_iam_role.linked"]


def test_policy_document_sources_and_lines(fixtures: Path) -> None:
    inv = load_hcl(fixtures / "workload")
    deploy = next(a.policy for a in inv.attachments if a.policy.address == "aws_iam_policy.deploy")
    sids = [s.sid for s in deploy.statements]
    assert sids == ["ReadParameters", "ManageControlTowerRoles", "EverythingButIam"]
    read = deploy.statements[0]
    assert read.file == "documents.tf"
    assert read.line == 28
    assert read.unresolved
    assert read.resources == ("arn:aws:ssm:*:*:parameter/app/*",)
    assert deploy.statements[2].not_actions == ("iam:*",)


def test_jsonencode_heredoc_and_file(fixtures: Path) -> None:
    inv = load_hcl(fixtures / "workload")
    policies = {a.policy.address: a.policy for a in inv.attachments}
    app = policies["aws_iam_role_policy.app_data"]
    assert [s.sid for s in app.statements] == ["ReadWriteData", "DescribeOnlyInHomeRegion"]
    assert app.statements[1].conditions[0].key == "aws:RequestedRegion"
    assert policies["aws_iam_group_policy.ops_trail"].statements[0].actions == (
        "cloudtrail:StopLogging",
    )
    assert policies["aws_iam_policy.unused"].statements[0].sid == "CleanUpLogs"


def test_identities_and_skips(fixtures: Path) -> None:
    inv = load_hcl(fixtures / "workload")
    pipeline = next(i for i in inv.identities if i.address == "aws_iam_role.pipeline")
    assert pipeline.kind is IdentityKind.ROLE
    assert pipeline.path == "/ci/"
    assert pipeline.file == "iam.tf"
    assert any("ReadOnlyAccess" in s for s in inv.skipped)


def test_broken_file_is_skipped(fixtures: Path) -> None:
    inv = load_hcl(fixtures / "broken")
    assert inv.attachments == []
    assert any("could not parse HCL" in s for s in inv.skipped)


def test_single_file_and_edge_cases(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        """
resource "aws_iam_role" "r" {
  name_prefix = "job-"
}

resource "aws_iam_role_policy" "computed" {
  role   = aws_iam_role.r.id
  policy = local.policy_json
}

resource "aws_iam_role_policy" "missing_doc" {
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.nope.json
}

resource "aws_iam_role_policy" "missing_file" {
  role   = aws_iam_role.r.id
  policy = file("nope.json")
}

resource "aws_iam_role_policy" "other_module_role" {
  role   = aws_iam_role.elsewhere.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }] })
}

resource "aws_iam_role_policy_attachment" "a" {
  role       = var.role_name
  policy_arn = aws_iam_policy.gone.arn
}

resource "aws_iam_role_policy_attachment" "b" {
  role       = "arn:aws:iam::111122223333:role/by-arn"
  policy_arn = "arn:aws:iam::111122223333:policy/inline-tf"
}

resource "aws_iam_policy" "named" {
  name   = "inline-tf"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "ec2:*", Resource = "*" }] })
}

resource "aws_iam_policy_attachment" "many" {
  name       = "many"
  roles      = [aws_iam_role.r.name]
  users      = ["someone"]
  groups     = ["team"]
  policy_arn = aws_iam_policy.named.arn
}

resource "aws_iam_role_policy_attachment" "computed_arn" {
  role       = aws_iam_role.r.name
  policy_arn = "arn:aws:iam::${var.account}:policy/x"
}

resource "aws_iam_role_policy_attachment" "unknown_arn" {
  role       = aws_iam_role.r.name
  policy_arn = "arn:aws:iam::111122223333:policy/not-here"
}

resource "aws_iam_user_group_membership" "m" {
  user   = "someone"
  groups = ["team"]
}
""",
        encoding="utf-8",
    )
    inv = load_hcl(tf)
    role = next(i for i in inv.identities if i.address == "aws_iam_role.r")
    assert role.name == "job-*"
    links = by_address(inv)
    assert links["aws_iam_policy.named"] == [
        "aws_iam_role.r",
        "external.role.by-arn",
        "external.user.someone",
    ]
    text = "\n".join(inv.skipped)
    assert "aws_iam_role_policy.computed" in text
    assert "nope not found" in text
    assert "policy file not found" in text
    assert "identity not found" in text
    assert "attached policy not found" in text
    assert "expression the tool cannot read" in text
    assert "policy ARN not found in the code" in text
