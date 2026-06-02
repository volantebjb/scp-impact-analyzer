"""Read IAM identities and identity policies from Terraform `.tf` source files.

Each folder is one Terraform module. References are resolved inside the folder only;
module calls are not followed (use plan JSON input for that).

python-hcl2 7 gives no line numbers for values, so they come from a scan of the source text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hcl2
from lark.exceptions import LarkError

from .inventory import InventoryBuilder
from .model import (
    Condition,
    Identity,
    IdentityKind,
    Inventory,
    PolicyDoc,
    PolicyError,
    Statement,
    clean_statement,
    replace_expressions,
    statements_from_document,
)

_DOC_REF = re.compile(r"^\$\{data\.aws_iam_policy_document\.([\w-]+)\.(?:json|minified_json)\}$")
_RES_REF = re.compile(r"^\$\{(aws_iam_(?:role|user|group|policy))\.([\w-]+)\.(?:name|id|arn)\}$")
_FILE_REF = re.compile(r"^\$\{file\(\"(?:\$\{path\.module\}/)?([^\"$]+)\"\)\}$")
_HEADER = re.compile(r'^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{')
_STATEMENT = re.compile(r"^\s*statement\s*\{")

_IDENTITY_TYPES = {
    "aws_iam_role": IdentityKind.ROLE,
    "aws_iam_user": IdentityKind.USER,
    "aws_iam_group": IdentityKind.GROUP,
}
_INLINE_TYPES = {
    "aws_iam_role_policy": ("role", IdentityKind.ROLE),
    "aws_iam_user_policy": ("user", IdentityKind.USER),
    "aws_iam_group_policy": ("group", IdentityKind.GROUP),
}
_ATTACH_TYPES = {
    "aws_iam_role_policy_attachment": ("role", IdentityKind.ROLE),
    "aws_iam_user_policy_attachment": ("user", IdentityKind.USER),
    "aws_iam_group_policy_attachment": ("group", IdentityKind.GROUP),
}


@dataclass
class _Block:
    mode: str  # "data" or "resource"
    type: str
    name: str
    body: dict[str, Any]
    file: str
    module: str
    line: int | None = None
    statement_lines: tuple[int, ...] = ()

    @property
    def address(self) -> str:
        prefix = f"{self.module}:" if self.module else ""
        middle = "data." if self.mode == "data" else ""
        return f"{prefix}{middle}{self.type}.{self.name}"


def parse_hcl(text: str) -> dict[str, Any]:
    parsed = hcl2.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("HCL did not parse to an object")
    return parsed


def _line_index(text: str) -> dict[tuple[str, str, str], tuple[int, tuple[int, ...]]]:
    """Line of each `resource`/`data` block and of the `statement` blocks inside it."""
    index: dict[tuple[str, str, str], tuple[int, tuple[int, ...]]] = {}
    current: tuple[str, str, str] | None = None
    start = 0
    statements: list[int] = []
    for number, line in enumerate(text.splitlines(), start=1):
        header = _HEADER.match(line)
        if header:
            if current:
                index[current] = (start, tuple(statements))
            current = (header.group(1), header.group(2), header.group(3))
            start, statements = number, []
        elif current and _STATEMENT.match(line):
            statements.append(number)
    if current:
        index[current] = (start, tuple(statements))
    return index


def load_hcl(root: Path) -> Inventory:
    """Read every `.tf` file under `root` (a file or a folder)."""
    files = [root] if root.is_file() else sorted(root.rglob("*.tf"))
    files = [f for f in files if ".terraform" not in f.parts]
    base = root.parent if root.is_file() else root
    modules: dict[str, list[_Block]] = {}
    builder = InventoryBuilder()
    for path in files:
        rel = path.relative_to(base).as_posix()
        module = path.parent.relative_to(base).as_posix()
        module = "" if module == "." else module
        try:
            text = path.read_text(encoding="utf-8")
            parsed = parse_hcl(text)
        except (LarkError, ValueError, UnicodeDecodeError) as exc:
            builder.skip(f"{rel}: could not parse HCL ({type(exc).__name__})")
            continue
        lines = _line_index(text)
        modules.setdefault(module, []).extend(_blocks(parsed, rel, module, lines))
    for module, blocks in modules.items():
        _Module(builder, blocks, base / module if module else base).read()
    return builder.build()


def _blocks(
    parsed: dict[str, Any],
    file: str,
    module: str,
    lines: dict[tuple[str, str, str], tuple[int, tuple[int, ...]]],
) -> list[_Block]:
    out: list[_Block] = []
    for mode in ("data", "resource"):
        for entry in parsed.get(mode, []):
            for rtype, named in entry.items():
                for name, body in named.items():
                    line, statements = lines.get((mode, rtype, name), (None, ()))
                    out.append(_Block(mode, rtype, name, body, file, module, line, statements))
    return out


def _str(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    return None


def _list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


class _Module:
    def __init__(self, builder: InventoryBuilder, blocks: list[_Block], folder: Path) -> None:
        self.b = builder
        self.blocks = blocks
        self.folder = folder
        self.docs = {
            blk.name: blk
            for blk in blocks
            if blk.mode == "data" and blk.type == "aws_iam_policy_document"
        }
        self.by_ref = {f"{blk.type}.{blk.name}": blk for blk in blocks if blk.mode == "resource"}
        self._doc_cache: dict[str, list[Statement]] = {}

    def read(self) -> None:
        resources = [blk for blk in self.blocks if blk.mode == "resource"]
        for blk in resources:
            if blk.type in _IDENTITY_TYPES:
                self._identity(blk)
        for blk in resources:
            if blk.type == "aws_iam_policy":
                self._managed_policy(blk)
        for blk in resources:
            self._links(blk)

    def _links(self, blk: _Block) -> None:
        if blk.type in _INLINE_TYPES:
            self._inline_policy(blk)
        elif blk.type in _ATTACH_TYPES:
            attr, kind = _ATTACH_TYPES[blk.type]
            self._attach(blk.body.get("policy_arn"), [(blk.body.get(attr), kind)])
        elif blk.type == "aws_iam_policy_attachment":
            targets = [(v, IdentityKind.ROLE) for v in _list(blk.body.get("roles"))]
            targets += [(v, IdentityKind.USER) for v in _list(blk.body.get("users"))]
            targets += [(v, IdentityKind.GROUP) for v in _list(blk.body.get("groups"))]
            self._attach(blk.body.get("policy_arn"), targets)
        elif blk.type == "aws_iam_role":
            self._role_extras(blk)
        elif blk.type == "aws_iam_group_membership":
            users = _list(blk.body.get("users"))
            self._memberships([blk.body.get("group")], users)
        elif blk.type == "aws_iam_user_group_membership":
            groups = _list(blk.body.get("groups"))
            self._memberships(groups, [blk.body.get("user")])

    def _inline_policy(self, blk: _Block) -> None:
        attr, kind = _INLINE_TYPES[blk.type]
        key = self._policy_from(blk, blk.body.get("policy"), blk.name)
        ident = self._identity_ref(blk.body.get(attr), kind)
        if key and ident:
            self.b.link(key, ident)

    def _memberships(self, groups: list[Any], users: list[Any]) -> None:
        for group_ref in groups:
            group = self._identity_ref(group_ref, IdentityKind.GROUP)
            for user_ref in users:
                user = self._identity_ref(user_ref, IdentityKind.USER)
                if group and user:
                    self.b.add_membership(group, user)

    def _identity(self, blk: _Block) -> None:
        name = _str(blk.body.get("name"))
        if name is None and _str(blk.body.get("name_prefix")):
            name = f"{blk.body['name_prefix']}*"
        if name is not None:
            name, _ = replace_expressions(name)
        path = _str(blk.body.get("path")) or "/"
        path, _ = replace_expressions(path)
        self.b.add_identity(
            Identity(
                kind=_IDENTITY_TYPES[blk.type],
                address=blk.address,
                name=name,
                path=path,
                file=blk.file,
                line=blk.line,
            )
        )

    def _managed_policy(self, blk: _Block) -> None:
        name = _str(blk.body.get("name")) or _str(blk.body.get("name_prefix")) or blk.name
        self._policy_from(blk, blk.body.get("policy"), name, key=blk.address, standalone=True)

    def _role_extras(self, blk: _Block) -> None:
        for i, inline in enumerate(blk.body.get("inline_policy", []) or []):
            if not isinstance(inline, dict) or "policy" not in inline:
                continue
            name = _str(inline.get("name")) or f"{blk.name}-inline-{i}"
            key = self._policy_from(
                blk, inline["policy"], name, key=f"{blk.address}.inline_policy[{i}]"
            )
            if key:
                self.b.link(key, blk.address)
        for arn in _list(blk.body.get("managed_policy_arns")):
            self._attach(arn, [(f"${{{blk.type}.{blk.name}.name}}", IdentityKind.ROLE)])

    def _attach(self, policy_arn: Any, targets: list[tuple[Any, IdentityKind]]) -> None:
        text = _str(policy_arn)
        if text is None:
            return
        match = _RES_REF.match(text)
        if match and match.group(1) == "aws_iam_policy":
            blk = self.by_ref.get(f"aws_iam_policy.{match.group(2)}")
            key = blk.address if blk else None
            if key is None:
                self.b.skip(f"attached policy not found: {text}")
        elif "${" in text:
            self.b.skip(f"policy ARN is an expression the tool cannot read: {text}")
            key = None
        else:
            key = self.b.policy_by_arn(text)
        if key is None:
            return
        for ref, kind in targets:
            ident = self._identity_ref(ref, kind)
            if ident:
                self.b.link(key, ident)

    def _identity_ref(self, value: Any, kind: IdentityKind) -> str | None:
        text = _str(value)
        if text is None:
            return None
        match = _RES_REF.match(text)
        if match:
            blk = self.by_ref.get(f"{match.group(1)}.{match.group(2)}")
            if blk is not None:
                return blk.address
            self.b.skip(f"identity not found in this folder: {text}")
            return None
        if "${" in text:
            name, _ = replace_expressions(text)
            return self.b.identity_by_name(kind, name)
        if text.startswith("arn:"):
            text = text.rsplit("/", 1)[-1]
        return self.b.identity_by_name(kind, text)

    def _policy_from(
        self,
        blk: _Block,
        value: Any,
        name: str,
        *,
        key: str | None = None,
        standalone: bool = False,
    ) -> str | None:
        key = key or blk.address
        try:
            statements = self._statements(value, blk)
        except PolicyError as exc:
            self.b.skip(f"{blk.address} ({blk.file}): {exc}")
            return None
        if statements is None:
            self.b.skip(f"{blk.address} ({blk.file}): policy is an expression the tool cannot read")
            return None
        policy = PolicyDoc(
            name=name, statements=statements, file=blk.file, line=blk.line, address=key
        )
        self.b.add_policy(key, policy, standalone=standalone)
        return key

    def _statements(self, value: Any, blk: _Block) -> list[Statement] | None:
        if isinstance(value, dict):
            return statements_from_document(value, line=blk.line)
        text = _str(value)
        if text is None:
            return None
        doc_match = _DOC_REF.match(text)
        if doc_match:
            return self._doc_statements(doc_match.group(1))
        document = self._document(text)
        if document is None:
            return None
        return statements_from_document(document, line=blk.line)

    def _document(self, text: str) -> str | dict[str, Any] | None:
        if text.startswith("${jsonencode(") and text.endswith(")}"):
            inner = text[len("${jsonencode(") : -2]
            try:
                return parse_hcl(f"document = {inner}")["document"]
            except LarkError, ValueError, KeyError:
                return None
        file_match = _FILE_REF.match(text)
        if file_match:
            path = self.folder / file_match.group(1)
            if not path.is_file():
                raise PolicyError(f"policy file not found: {file_match.group(1)}")
            return path.read_text(encoding="utf-8")
        return text if text.lstrip().startswith("{") else None

    def _doc_statements(self, name: str) -> list[Statement]:
        if name in self._doc_cache:
            return self._doc_cache[name]
        blk = self.docs.get(name)
        if blk is None:
            raise PolicyError(f"data.aws_iam_policy_document.{name} not found in this folder")
        self._doc_cache[name] = []  # stops a loop between documents
        statements: list[Statement] = []
        for attr in ("source_policy_documents", "source_json"):
            for ref in _list(blk.body.get(attr)):
                statements.extend(self._statements(ref, blk) or [])
        raws = blk.body.get("statement", []) or []
        statements.extend(_hcl_statement(raw, blk, i) for i, raw in enumerate(raws))
        for ref in _list(blk.body.get("override_policy_documents")):
            statements.extend(self._statements(ref, blk) or [])
        self._doc_cache[name] = statements
        return statements


def _hcl_statement(raw: dict[str, Any], blk: _Block, index: int) -> Statement:
    conditions = [
        Condition(
            str(cond.get("test", "")),
            str(cond.get("variable", "")),
            tuple(_list(cond.get("values"))),
        )
        for cond in raw.get("condition", []) or []
    ]
    line = blk.statement_lines[index] if index < len(blk.statement_lines) else blk.line
    statement = Statement(
        effect=_str(raw.get("effect")) or "Allow",
        sid=_str(raw.get("sid")) or "",
        actions=tuple(_list(raw.get("actions"))),
        not_actions=tuple(_list(raw.get("not_actions"))),
        resources=tuple(_list(raw.get("resources"))),
        not_resources=tuple(_list(raw.get("not_resources"))),
        conditions=tuple(conditions),
        line=line,
        file=blk.file,
    )
    return clean_statement(statement)
