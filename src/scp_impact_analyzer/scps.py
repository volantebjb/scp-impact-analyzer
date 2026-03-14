"""Load service control policies from JSON files.

Accepted shape, in a single file or in every `*.json` file of a folder:

- a plain policy document: `{"Version": ..., "Statement": [...]}`. The name is the file name.
"""

from __future__ import annotations

import json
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


def _from_data(data: Any, file: Path) -> list[PolicyDoc]:
    if isinstance(data, dict) and "Statement" in data:
        return [PolicyDoc(file.stem, statements_from_document(data), file=file.as_posix())]
    raise PolicyError("expected a policy document")
