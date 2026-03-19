"""Load service control policies from JSON files.

Accepted shapes, in a single file or in every `*.json` file of a folder:

- a plain policy document: `{"Version": ..., "Statement": [...]}`. The name is the file name.
- the output of `aws organizations describe-policy`: `{"Policy": {"PolicySummary": {"Name"},
  "Content": "<json string>"}}`.
- a list of `{"Name": ..., "Content": <document or json string>}` objects (keys in any case).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .model import PolicyDoc, PolicyError, statements_from_document


def load_scps(paths: list[Path]) -> list[PolicyDoc]:
    out: list[PolicyDoc] = []
    for path in paths:
        files = sorted(path.glob("*.json")) if path.is_dir() else [path]
        if not files:
            raise PolicyError(f"{path}: no *.json files")
        for file in files:
            out.extend(_load_file(file))
    names = [p.name for p in out]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise PolicyError(f"duplicate SCP names: {', '.join(dupes)}")
    return out


def _load_file(file: Path) -> list[PolicyDoc]:
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{file}: not valid JSON ({exc.msg}, line {exc.lineno})") from exc
    try:
        return _from_data(data, file)
    except PolicyError as exc:
        raise PolicyError(f"{file}: {exc}") from exc


def _get(obj: Mapping[Any, Any], *names: str) -> Any:
    lowered = {str(k).lower(): v for k, v in obj.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _from_data(data: Any, file: Path) -> list[PolicyDoc]:
    if isinstance(data, dict) and "Statement" in data:
        return [PolicyDoc(file.stem, statements_from_document(data), file=file.as_posix())]
    if isinstance(data, dict) and isinstance(data.get("Policy"), dict):
        policy = data["Policy"]
        summary = policy.get("PolicySummary") or {}
        name = summary.get("Name") or file.stem
        return [
            PolicyDoc(name, statements_from_document(policy.get("Content")), file=file.as_posix())
        ]
    if isinstance(data, list):
        out: list[PolicyDoc] = []
        for i, item in enumerate(data):
            if not isinstance(item, dict):
                raise PolicyError(f"item {i} must be an object")
            name = _get(item, "Name") or f"{file.stem}[{i}]"
            content = _get(item, "Content", "Policy", "Document")
            if content is None:
                raise PolicyError(f"item {i} ({name}) has no Content")
            out.append(
                PolicyDoc(str(name), statements_from_document(content), file=file.as_posix())
            )
        return out
    raise PolicyError("expected a policy document, describe-policy output, or a list of policies")
