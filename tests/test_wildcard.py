import pytest

from scp_impact_analyzer import wildcard


@pytest.mark.parametrize(
    ("text", "pattern", "expected"),
    [
        ("s3:GetObject", "s3:Get*", True),
        ("s3:GetObject", "s3:get*", False),
        ("s3:PutObject", "s3:Get*", False),
        ("ec2:RunInstances", "*", True),
        ("abc", "a?c", True),
        ("ac", "a?c", False),
        ("", "*", True),
    ],
)
def test_matches(text: str, pattern: str, expected: bool) -> None:
    assert wildcard.matches(text, pattern) is expected


def test_matches_ignore_case() -> None:
    assert wildcard.matches("S3:GETOBJECT", "s3:Get*", ignore_case=True)


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("s3:Get*", "s3:*Object", True),
        ("s3:Get*", "s3:Put*", False),
        ("*", "iam:CreateRole", True),
        ("arn:aws:s3:::a/*", "arn:aws:s3:::b/*", False),
        ("a?c", "ab*", True),
        ("a?", "abc", False),
        ("*x", "*y", False),
        ("*", "*", True),
    ],
)
def test_intersects(a: str, b: str, expected: bool) -> None:
    assert wildcard.intersects(a, b) is expected
    assert wildcard.intersects(b, a) is expected


@pytest.mark.parametrize(
    ("outer", "inner", "expected"),
    [
        ("s3:*", "s3:Get*", True),
        ("s3:Get*", "s3:*", False),
        ("*", "anything?*", True),
        ("s3:GetObject", "s3:GetObject", True),
        ("s3:Get?bject", "s3:GetObject", True),
        ("s3:Get?bject", "s3:Get*bject", False),
        ("a*?", "a?*", True),
        ("a?*", "a*?", True),
        ("a*", "a", True),
        ("a?", "a", False),
    ],
)
def test_contains(outer: str, inner: str, expected: bool) -> None:
    assert wildcard.contains(outer, inner) is expected


def test_normalize_collapses_runs() -> None:
    assert wildcard.normalize("a**?*b") == "a?*b"
    assert wildcard.normalize("AB*", ignore_case=True) == "ab*"


def test_has_wildcard() -> None:
    assert wildcard.has_wildcard("a*")
    assert wildcard.has_wildcard("a?")
    assert not wildcard.has_wildcard("abc")
