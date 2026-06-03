import json
from pathlib import Path

import pytest

from scp_impact_analyzer.model import PolicyError
from scp_impact_analyzer.scps import load_scps


def test_control_tower_folder(control_tower: Path) -> None:
    scps = load_scps([control_tower])
    names = [s.name for s in scps]
    assert "region-deny" in names
    region = next(s for s in scps if s.name == "region-deny")
    assert "iam:*" in region.statements[0].not_actions


def test_list_with_string_content(fixtures: Path) -> None:
    scps = load_scps([fixtures / "scps" / "tricky.json"])
    assert [s.name for s in scps] == ["deny-root", "require-tls", "only-our-accounts"]
    assert scps[1].statements[0].sid == "DenyInsecureTransport"


def test_describe_policy_output(tmp_path: Path) -> None:
    doc = {"Statement": [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]}
    path = tmp_path / "p.json"
    path.write_text(
        json.dumps({"Policy": {"PolicySummary": {"Name": "FromOrg"}, "Content": json.dumps(doc)}}),
        encoding="utf-8",
    )
    [scp] = load_scps([path])
    assert scp.name == "FromOrg"


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{", "not valid JSON"),
        ('"x"', "expected a policy document"),
        ("[1]", "item 0 must be an object"),
        ('[{"Name": "a"}]', "has no Content"),
    ],
)
def test_bad_files(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError, match=message):
        load_scps([path])


def test_duplicate_names_and_empty_folder(tmp_path: Path) -> None:
    doc = '{"Statement": [{"Effect": "Deny", "Action": "*"}]}'
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "same.json").write_text(doc, encoding="utf-8")
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "same.json").write_text(doc, encoding="utf-8")
    with pytest.raises(PolicyError, match="duplicate"):
        load_scps([tmp_path / "a", tmp_path / "b"])
    (tmp_path / "empty").mkdir()
    with pytest.raises(PolicyError, match=r"no \*\.json"):
        load_scps([tmp_path / "empty"])
