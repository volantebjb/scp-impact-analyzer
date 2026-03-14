from pathlib import Path

import pytest

from scp_impact_analyzer.model import PolicyError
from scp_impact_analyzer.scps import load_scps


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{", "not valid JSON"),
        ('"x"', "expected a policy document"),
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
    with pytest.raises(PolicyError, match="no \\*.json"):
        load_scps([tmp_path / "empty"])
