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


def test_normalize_collapses_runs() -> None:
    assert wildcard.normalize("a**?*b") == "a?*b"
    assert wildcard.normalize("AB*", ignore_case=True) == "ab*"


def test_has_wildcard() -> None:
    assert wildcard.has_wildcard("a*")
    assert wildcard.has_wildcard("a?")
    assert not wildcard.has_wildcard("abc")
