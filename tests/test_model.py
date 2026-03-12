import pytest

from scp_impact_analyzer.model import PolicyError, statements_from_document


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
