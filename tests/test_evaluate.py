from typing import Any

from scp_impact_analyzer.evaluate import action_overlap, resource_overlap
from scp_impact_analyzer.model import Statement, statement_from_json


def st(**raw: Any) -> Statement:
    return statement_from_json(raw)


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
