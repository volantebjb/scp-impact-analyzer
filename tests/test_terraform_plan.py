import json
from pathlib import Path
from typing import Any

import pytest

from scp_impact_analyzer.model import PolicyError
from scp_impact_analyzer.terraform_plan import config_address, is_plan_json, load_plan


def test_config_address() -> None:
    assert config_address('module.a["x"].aws_iam_role.r[0]') == "module.a.aws_iam_role.r"


def test_plan_links(fixtures: Path) -> None:
    inv = load_plan(fixtures / "plan" / "plan.json")
    links = {a.policy.address: [i.address for i in a.identities] for a in inv.attachments}
    assert links == {
        "module.app.aws_iam_policy.this": ["module.app.aws_iam_role.this"],
        "aws_iam_role.ops[0].inline_policy[0]": ["aws_iam_role.ops[0]"],
        "aws_iam_role_policy.kms": ["aws_iam_role.ops[0]"],
    }
    assert inv.skipped == ["aws_iam_policy.later: policy is only known after apply"]


def test_is_plan_json(fixtures: Path, tmp_path: Path) -> None:
    assert is_plan_json(fixtures / "plan" / "plan.json")
    assert not is_plan_json(fixtures / "scps" / "tricky.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert not is_plan_json(bad)
    assert not is_plan_json(fixtures / "workload")


def write_plan(tmp_path: Path, resources: list[dict[str, Any]], config: list[Any]) -> Path:
    plan = {
        "planned_values": {"root_module": {"resources": resources}},
        "configuration": {"root_module": {"resources": config}},
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return path


def res(rtype: str, name: str, values: dict[str, Any]) -> dict[str, Any]:
    return {
        "address": f"{rtype}.{name}",
        "mode": "managed",
        "type": rtype,
        "name": name,
        "values": values,
    }


POLICY = json.dumps({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})


def test_plan_attachment_kinds(tmp_path: Path) -> None:
    path = write_plan(
        tmp_path,
        [
            res("aws_iam_user", "u", {"name": "dev"}),
            res("aws_iam_group", "g", {"name": "devs"}),
            res("aws_iam_policy", "p", {"name": "p", "policy": POLICY}),
            res(
                "aws_iam_policy_attachment",
                "a",
                {
                    "roles": ["r1"],
                    "users": [],
                    "groups": ["devs"],
                    "policy_arn": "arn:aws:iam::111122223333:policy/p",
                },
            ),
            res("aws_iam_group_membership", "m", {"group": "devs", "users": ["dev"]}),
            res("aws_iam_user_group_membership", "n", {"user": "dev", "groups": ["devs"]}),
            res("aws_iam_user_policy", "inline", {"user": "dev", "policy": "not json"}),
            res("aws_iam_role_policy", "lost", {"policy": POLICY}),
            res(
                "aws_iam_role_policy_attachment",
                "managed",
                {"role": "r1", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
            ),
            res("aws_iam_role_policy_attachment", "unknown", {"role": "r1"}),
        ],
        [
            {
                "address": "aws_iam_policy_attachment.a",
                "expressions": {"users": {"references": ["aws_iam_user.u.name", "aws_iam_user.u"]}},
            }
        ],
    )
    inv = load_plan(path)
    links = {a.policy.address: sorted(i.address for i in a.identities) for a in inv.attachments}
    assert links["aws_iam_policy.p"] == ["aws_iam_user.u", "external.role.r1"]
    text = "\n".join(inv.skipped)
    assert "aws_iam_user_policy.inline: not valid JSON" in text
    assert "aws_iam_role_policy.lost: role is only known after apply" in text
    assert "AWS managed policy" in text
    assert "aws_iam_role_policy_attachment.unknown: policy_arn is only known after apply" in text


def test_not_a_plan(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_plan(path)
