from typing import Any

import pytest

from scp_impact_analyzer.evaluate import (
    Context,
    Settings,
    Severity,
    Tri,
    action_overlap,
    analyze,
    evaluate_conditions,
    resource_overlap,
)
from scp_impact_analyzer.model import (
    Attachment,
    Identity,
    IdentityKind,
    Inventory,
    PolicyDoc,
    Statement,
    statement_from_json,
    statements_from_document,
)

ACCOUNT = "111122223333"


def st(**raw: Any) -> Statement:
    return statement_from_json(raw)


def role(name: str, path: str = "/") -> Identity:
    return Identity(IdentityKind.ROLE, f"aws_iam_role.{name}", name, path=path)


def run(
    allow: list[dict[str, Any]],
    deny: list[dict[str, Any]],
    identities: list[Identity] | None = None,
    settings: Settings | None = None,
) -> Any:
    policy = PolicyDoc("p", statements_from_document({"Statement": allow}), file="main.tf")
    scp = PolicyDoc("scp", statements_from_document({"Statement": deny}))
    inv = Inventory(attachments=[Attachment(policy, identities or [role("app")])])
    return analyze(inv, [scp], settings or Settings(account_id=ACCOUNT))


ALLOW_S3 = {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"}


def test_action_wildcards_overlap() -> None:
    allow = st(Effect="Allow", Action="s3:Put*", Resource="*")
    deny = st(Effect="Deny", Action="s3:PutObject*", Resource="*")
    overlap = action_overlap(allow, deny)
    assert overlap is not None
    assert overlap.parts == ["s3:PutObject*"]
    assert not overlap.full


def test_action_case_is_ignored() -> None:
    allow = st(Effect="Allow", Action="S3:GETOBJECT", Resource="*")
    deny = st(Effect="Deny", Action="s3:get*", Resource="*")
    overlap = action_overlap(allow, deny)
    assert overlap is not None
    assert overlap.full


def test_no_action_overlap() -> None:
    allow = st(Effect="Allow", Action="s3:Get*", Resource="*")
    deny = st(Effect="Deny", Action="s3:Put*", Resource="*")
    assert action_overlap(allow, deny) is None


def test_deny_not_action_exempts_listed_actions() -> None:
    deny = st(Effect="Deny", NotAction=["iam:*", "sts:*"], Resource="*")
    assert action_overlap(st(Effect="Allow", Action="iam:CreateRole", Resource="*"), deny) is None
    overlap = action_overlap(st(Effect="Allow", Action="ec2:*", Resource="*"), deny)
    assert overlap is not None
    assert overlap.full


def test_deny_not_action_with_partial_exemption() -> None:
    deny = st(Effect="Deny", NotAction=["s3:GetBucketLocation"], Resource="*")
    overlap = action_overlap(st(Effect="Allow", Action="s3:*", Resource="*"), deny)
    assert overlap is not None
    assert overlap.parts == ["s3:* (except s3:GetBucketLocation)"]
    assert not overlap.full


def test_allow_not_action() -> None:
    allow = st(Effect="Allow", NotAction="iam:*", Resource="*")
    assert action_overlap(allow, st(Effect="Deny", Action="iam:CreateUser", Resource="*")) is None
    overlap = action_overlap(allow, st(Effect="Deny", Action="ec2:RunInstances", Resource="*"))
    assert overlap is not None
    assert overlap.parts == ["ec2:RunInstances"]
    both = action_overlap(allow, st(Effect="Deny", NotAction="sts:*", Resource="*"))
    assert both is not None
    assert not both.full


def test_resource_overlap_and_coverage() -> None:
    allow = st(Effect="Allow", Action="s3:*", Resource=["arn:aws:s3:::logs/*"])
    wide = resource_overlap(allow, st(Effect="Deny", Action="s3:*", Resource="arn:aws:s3:::*"))
    assert wide is not None
    assert wide.full
    other = st(Effect="Deny", Action="s3:*", Resource="arn:aws:s3:::data/*")
    assert resource_overlap(allow, other) is None


def test_resource_is_case_sensitive() -> None:
    allow = st(Effect="Allow", Action="s3:*", Resource="arn:aws:s3:::Logs/*")
    deny = st(Effect="Deny", Action="s3:*", Resource="arn:aws:s3:::logs/*")
    assert resource_overlap(allow, deny) is None


def test_deny_not_resource() -> None:
    deny = st(Effect="Deny", Action="s3:*", NotResource="arn:aws:s3:::safe-*")
    safe = st(Effect="Allow", Action="s3:*", Resource="arn:aws:s3:::safe-bucket")
    assert resource_overlap(safe, deny) is None
    other = st(Effect="Allow", Action="s3:*", Resource="arn:aws:s3:::other")
    assert resource_overlap(other, deny) is not None


def test_allow_not_resource() -> None:
    allow = st(Effect="Allow", Action="s3:*", NotResource="arn:aws:s3:::secret/*")
    inside = st(Effect="Deny", Action="s3:*", Resource="arn:aws:s3:::secret/a")
    assert resource_overlap(allow, inside) is None
    outside = st(Effect="Deny", Action="s3:*", Resource="arn:aws:s3:::open/a")
    assert resource_overlap(allow, outside) is not None
    both = st(Effect="Deny", Action="s3:*", NotResource="arn:aws:s3:::x")
    assert resource_overlap(allow, both) is not None


def ctx(identity: Identity | None = None, **settings: Any) -> Context:
    allow = st(Effect="Allow", Action="*", Resource="*")
    return Context.for_principal(identity or role("app"), Settings(**settings), allow)


def cond(block: dict[str, Any], context: Context) -> Tri:
    deny = st(Effect="Deny", Action="*", Resource="*", Condition=block)
    return evaluate_conditions(deny.conditions, context).state


def test_principal_arn_exemption() -> None:
    exempt = {"ArnNotLike": {"aws:PrincipalARN": "arn:aws:iam::*:role/AWSControlTowerExecution"}}
    assert cond(exempt, ctx(role("AWSControlTowerExecution"))) is Tri.FALSE
    assert cond(exempt, ctx(role("app"))) is Tri.TRUE


def test_principal_arn_partition_wildcard() -> None:
    exempt = {"ArnNotLike": {"aws:PrincipalArn": "arn:*:iam::*:role/AWSControlTowerExecution"}}
    assert cond(exempt, ctx(role("AWSControlTowerExecution"))) is Tri.FALSE


def test_root_only_deny_never_hits_roles_or_unknown_principals() -> None:
    root = {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}}
    assert cond(root, ctx(role("app"))) is Tri.FALSE
    unknown = Context.for_principal(None, Settings(), st(Effect="Allow", Action="*"))
    assert cond(root, unknown) is Tri.FALSE


def test_principal_arn_with_unknown_role_name() -> None:
    exempt = {"StringNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/admin-*"}}
    assert cond(exempt, ctx(role("app-*"))) is Tri.TRUE
    assert cond(exempt, ctx(role("*"))) is Tri.UNKNOWN


def test_principal_arn_string_equals_exact() -> None:
    block = {"StringNotEquals": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT}:role/app"}}
    assert cond(block, ctx(account_id=ACCOUNT)) is Tri.FALSE
    assert cond(block, ctx()) is Tri.UNKNOWN


def test_principal_account() -> None:
    block = {"StringNotEquals": {"aws:PrincipalAccount": [ACCOUNT]}}
    assert cond(block, ctx(account_id=ACCOUNT)) is Tri.FALSE
    assert cond(block, ctx(account_id="999999999999")) is Tri.TRUE
    assert cond(block, ctx()) is Tri.UNKNOWN


def test_requested_region() -> None:
    block = {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1", "us-west-2"]}}
    assert cond(block, ctx(regions=("us-east-1",))) is Tri.FALSE
    assert cond(block, ctx(regions=("eu-west-1",))) is Tri.TRUE
    assert cond(block, ctx(regions=("us-east-1", "eu-west-1"))) is Tri.PARTIAL
    assert cond(block, ctx()) is Tri.UNKNOWN


def test_requested_region_like_and_ignore_case() -> None:
    like = {"StringNotLike": {"aws:RequestedRegion": "us-*"}}
    assert cond(like, ctx(regions=("us-east-2",))) is Tri.FALSE
    ignore = {"StringEqualsIgnoreCase": {"aws:RequestedRegion": "EU-WEST-1"}}
    assert cond(ignore, ctx(regions=("eu-west-1",))) is Tri.TRUE


def test_allow_condition_narrows_region() -> None:
    allow = st(
        Effect="Allow",
        Action="ec2:*",
        Resource="*",
        Condition={"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
    )
    context = Context.for_principal(
        role("app"), Settings(regions=("us-east-1", "eu-west-1")), allow
    )
    assert context.values["aws:requestedregion"] == ("us-east-1",)
    block = {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}}
    assert cond(block, context) is Tri.FALSE


def test_allow_condition_on_new_key_is_used() -> None:
    allow = st(
        Effect="Allow",
        Action="s3:*",
        Resource="*",
        Condition={"Bool": {"aws:SecureTransport": "true"}},
    )
    context = Context.for_principal(role("app"), Settings(), allow)
    block = {"Bool": {"aws:SecureTransport": "false"}}
    assert cond(block, context) is Tri.FALSE


def test_conditions_are_anded() -> None:
    block = {
        "StringNotEquals": {"aws:RequestedRegion": "us-east-1"},
        "ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/AWSControlTowerExecution"},
    }
    assert cond(block, ctx(role("AWSControlTowerExecution"), regions=("eu-west-1",))) is Tri.FALSE
    assert cond(block, ctx(role("app"), regions=("eu-west-1",))) is Tri.TRUE
    assert cond(block, ctx(role("app"))) is Tri.UNKNOWN


@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ({"Null": {"aws:PrincipalArn": "true"}}, Tri.FALSE),
        ({"Null": {"aws:PrincipalArn": "false"}}, Tri.TRUE),
        ({"Null": {"s3:x-amz-server-side-encryption": "true"}}, Tri.UNKNOWN),
        ({"StringNotEqualsIfExists": {"aws:RequestedRegion": "us-east-1"}}, Tri.FALSE),
        ({"StringEqualsIfExists": {"ec2:InstanceType": "t3.micro"}}, Tri.UNKNOWN),
        ({"ForAnyValue:StringEquals": {"aws:TagKeys": "x"}}, Tri.UNKNOWN),
        ({"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}}, Tri.UNKNOWN),
        ({"Bool": {"aws:PrincipalIsAWSService": "true"}}, Tri.FALSE),
        ({"StringEquals": {"aws:PrincipalType": "AssumedRole"}}, Tri.TRUE),
        ({"StringEquals": {"aws:PrincipalArn": "${aws:username}"}}, Tri.UNKNOWN),
        ({"IpAddress": {"aws:PrincipalAccount": "10.0.0.0/8"}}, Tri.UNKNOWN),
    ],
)
def test_condition_operators(block: dict[str, Any], expected: Tri) -> None:
    assert cond(block, ctx(regions=("us-east-1",), account_id=ACCOUNT)) is expected


def test_user_principal_type() -> None:
    user = Identity(IdentityKind.USER, "aws_iam_user.u", "u")
    block = {"StringEquals": {"aws:PrincipalType": "User"}}
    assert cond(block, ctx(user)) is Tri.TRUE


def test_unconditional_full_block_is_critical() -> None:
    result = run([ALLOW_S3], [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}])
    [finding] = result.findings
    assert finding.severity is Severity.CRITICAL
    assert not finding.conditional
    assert finding.principals == [f"arn:aws:iam::{ACCOUNT}:role/app"]
    assert finding.rule_id == "scp/Statement[0]"


def test_unconditional_partial_block_is_high() -> None:
    result = run([ALLOW_S3], [{"Effect": "Deny", "Action": "s3:PutObject", "Resource": "*"}])
    assert [f.severity for f in result.findings] == [Severity.HIGH]
    assert result.findings[0].actions == ["s3:PutObject"]


def test_partial_region_block_is_high() -> None:
    deny = {
        "Effect": "Deny",
        "NotAction": "iam:*",
        "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}},
    }
    result = run([ALLOW_S3], [deny], settings=Settings(regions=("us-east-1", "eu-west-1")))
    [finding] = result.findings
    assert finding.severity is Severity.HIGH
    assert any("holds only for eu-west-1" in n for n in finding.notes)


def test_unknown_condition_is_medium() -> None:
    deny = {
        "Effect": "Deny",
        "Action": "s3:*",
        "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}},
    }
    result = run([ALLOW_S3], [deny])
    assert [f.severity for f in result.findings] == [Severity.MEDIUM]
    assert result.findings[0].conditional


def test_caller_controlled_condition_is_low() -> None:
    deny = {
        "Effect": "Deny",
        "Action": "s3:*",
        "Resource": "*",
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    result = run([ALLOW_S3], [deny])
    assert [f.severity for f in result.findings] == [Severity.LOW]


def test_exemption_is_recorded_not_reported() -> None:
    deny = {
        "Sid": "Protect",
        "Effect": "Deny",
        "Action": "s3:*",
        "Resource": "*",
        "Condition": {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/app"}},
    }
    result = run([ALLOW_S3], [deny])
    assert result.findings == []
    [exemption] = result.exemptions
    assert exemption.scp_sid == "Protect"
    assert "does not hold" in exemption.reason


def test_principals_are_merged_into_one_finding() -> None:
    result = run(
        [ALLOW_S3],
        [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}],
        identities=[role("a"), role("b")],
    )
    [finding] = result.findings
    assert len(finding.principals) == 2


def test_service_linked_role_is_skipped() -> None:
    linked = role("AWSServiceRoleForX", path="/aws-service-role/x.amazonaws.com/")
    result = run(
        [ALLOW_S3], [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}], identities=[linked]
    )
    assert result.findings == []
    assert any("service-linked" in s for s in result.skipped)


def test_unattached_policy_uses_unknown_principal() -> None:
    policy = PolicyDoc("p", statements_from_document({"Statement": [ALLOW_S3]}))
    scp = PolicyDoc(
        "scp",
        statements_from_document(
            {"Statement": [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]}
        ),
    )
    result = analyze(Inventory(attachments=[Attachment(policy)]), [scp], Settings())
    assert result.findings[0].principals == ["(not attached in this code)"]


def test_deny_statements_in_identity_policy_and_allow_in_scp_are_ignored() -> None:
    result = run(
        [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}],
        [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    )
    assert result.findings == []
    assert result.statements == 0
    assert result.scp_statements == 0


def test_findings_are_sorted_by_severity() -> None:
    denies = [
        {
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        },
        {"Effect": "Deny", "Action": "s3:*", "Resource": "*"},
    ]
    result = run([ALLOW_S3], denies)
    assert [f.severity for f in result.findings] == [Severity.CRITICAL, Severity.LOW]
    assert result.count(Severity.CRITICAL) == 1
