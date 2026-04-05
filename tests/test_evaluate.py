from typing import Any

import pytest

from scp_impact_analyzer.evaluate import (
    Context,
    Settings,
    Tri,
    action_overlap,
    evaluate_conditions,
    resource_overlap,
)
from scp_impact_analyzer.model import Identity, IdentityKind, Statement, statement_from_json

ACCOUNT = "111122223333"


def st(**raw: Any) -> Statement:
    return statement_from_json(raw)


def role(name: str, path: str = "/") -> Identity:
    return Identity(IdentityKind.ROLE, f"aws_iam_role.{name}", name, path=path)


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
    return Context.for_principal(identity or role("app"), Settings(**settings))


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
    unknown = Context.for_principal(None, Settings())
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


def test_requested_region_like_and_ignore_case() -> None:
    like = {"StringNotLike": {"aws:RequestedRegion": "us-*"}}
    assert cond(like, ctx(regions=("us-east-2",))) is Tri.FALSE
    ignore = {"StringEqualsIgnoreCase": {"aws:RequestedRegion": "EU-WEST-1"}}
    assert cond(ignore, ctx(regions=("eu-west-1",))) is Tri.TRUE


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
        ({"IpAddress": {"aws:PrincipalAccount": "10.0.0.0/8"}}, Tri.UNKNOWN),
    ],
)
def test_condition_operators(block: dict[str, Any], expected: Tri) -> None:
    assert cond(block, ctx(regions=("us-east-1",), account_id=ACCOUNT)) is expected


def test_user_principal_type() -> None:
    user = Identity(IdentityKind.USER, "aws_iam_user.u", "u")
    block = {"StringEquals": {"aws:PrincipalType": "User"}}
    assert cond(block, ctx(user)) is Tri.TRUE
