import pytest

from scp_impact_analyzer.model import (
    Identity,
    IdentityKind,
    PolicyError,
    replace_expressions,
    statements_from_document,
)


def test_single_statement_object_and_string_values() -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": True}},
        },
    }
    [st] = statements_from_document(doc)
    assert st.actions == ("s3:GetObject",)
    assert st.resources == ("*",)
    assert st.conditions[0].values == ("true",)
    assert st.label(3) == "Statement[3]"


def test_document_from_json_string() -> None:
    text = '{"Statement": [{"Sid": "A", "Effect": "Deny", "NotAction": ["iam:*"]}]}'
    [st] = statements_from_document(text)
    assert st.is_deny
    assert st.not_actions == ("iam:*",)
    assert st.label(0) == "A"


@pytest.mark.parametrize(
    "doc",
    [
        "not json",
        {"Version": "2012-10-17"},
        {"Statement": "x"},
        {"Statement": ["x"]},
        {"Statement": [{"Effect": "Maybe", "Action": "*"}]},
        {"Statement": [{"Effect": "Allow"}]},
        {"Statement": [{"Effect": "Allow", "Action": "*", "NotAction": "iam:*"}]},
        {"Statement": [{"Effect": "Allow", "Action": "*", "Condition": ["x"]}]},
        {"Statement": [{"Effect": "Allow", "Action": "*", "Condition": {"Bool": "x"}}]},
    ],
)
def test_invalid_documents(doc: object) -> None:
    with pytest.raises(PolicyError):
        statements_from_document(doc)


def test_replace_expressions() -> None:
    assert replace_expressions("plain") == ("plain", False)
    assert replace_expressions("${aws_s3_bucket.b.arn}/*") == ("*/*", True)
    assert replace_expressions("a-${lookup({x = 1}, y)}-b") == ("a-*-b", True)


def test_terraform_expressions_mark_statement_unresolved() -> None:
    doc = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "${var.arn}"}]}
    [st] = statements_from_document(doc)
    assert st.unresolved
    assert st.resources == ("*",)


def test_arn_patterns() -> None:
    role = Identity(IdentityKind.ROLE, "r", "app", path="/ci/")
    assert role.arn_pattern("111122223333") == "arn:aws:iam::111122223333:role/ci/app"
    assert role.arn_pattern(None) == "arn:aws:iam::????????????:role/ci/app"
    group = Identity(IdentityKind.GROUP, "g", "ops")
    assert group.arn_pattern("111122223333") == "arn:aws:iam::111122223333:user/*"
    unnamed = Identity(IdentityKind.USER, "u", None)
    assert unnamed.arn_pattern("111122223333") == "arn:aws:iam::111122223333:user/*"


def test_iam_policy_variables_are_kept() -> None:
    assert replace_expressions("arn:aws:s3:::home/${aws:username}/*") == (
        "arn:aws:s3:::home/${aws:username}/*",
        False,
    )
    assert replace_expressions("${aws:PrincipalTag/team}-${var.x}") == (
        "${aws:PrincipalTag/team}-*",
        True,
    )


def test_iam_variable_in_resource_matches_anything() -> None:
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::home/${aws:username}/*"}
        ]
    }
    [st] = statements_from_document(doc)
    assert st.resources == ("arn:aws:s3:::home/*/*",)
    assert not st.unresolved
