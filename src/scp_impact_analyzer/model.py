"""Data types shared by the parsers, the evaluator and the reports."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

# Twelve single-character wildcards: any account ID, but never more than one ARN segment
UNKNOWN_ACCOUNT = "?" * 12


class PolicyError(ValueError):
    """A policy document that cannot be read."""


@dataclass(frozen=True)
class Condition:
    """One operator/key pair of a Condition block, for example StringLike aws:PrincipalArn."""

    operator: str
    key: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class Statement:
    effect: str
    sid: str = ""
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    conditions: tuple[Condition, ...] = ()
    line: int | None = None
    file: str = ""
    # True when a value came from a Terraform expression the tool could not read. Such a
    # value is replaced by `*`, so a finding on it may be wider than the real policy.
    unresolved: bool = False

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    @property
    def is_deny(self) -> bool:
        return self.effect.lower() == "deny"

    def label(self, index: int) -> str:
        return self.sid or f"Statement[{index}]"


@dataclass
class PolicyDoc:
    """A named policy document. `statements` keep the order of the source."""

    name: str
    statements: list[Statement]
    file: str = ""
    line: int | None = None
    address: str = ""


class IdentityKind(StrEnum):
    ROLE = "role"
    USER = "user"
    GROUP = "group"


@dataclass
class Identity:
    """An IAM role, user or group found in Terraform."""

    kind: IdentityKind
    address: str
    name: str | None
    path: str = "/"
    file: str = ""
    line: int | None = None
    members: list[str] = field(default_factory=list)

    def arn_pattern(self, account_id: str | None) -> str:
        """The aws:PrincipalArn of a call made by this identity, as a pattern.

        An unknown account becomes twelve `?` (any 12-character account ID), an unknown name
        becomes `*`. A group is never the principal: its users are.
        """
        account = account_id or UNKNOWN_ACCOUNT
        name = self.name if self.name else "*"
        path = self.path or "/"
        if self.kind is IdentityKind.GROUP:
            return f"arn:aws:iam::{account}:user/*"
        return f"arn:aws:iam::{account}:{self.kind.value}{path}{name}"


@dataclass
class Attachment:
    """An identity policy and the identities it is attached to (empty: not attached)."""

    policy: PolicyDoc
    identities: list[Identity] = field(default_factory=list)


@dataclass
class Inventory:
    """Everything the Terraform parsers found."""

    attachments: list[Attachment] = field(default_factory=list)
    identities: list[Identity] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, list | tuple):
        return tuple(_scalar(v) for v in value)
    return (_scalar(value),)


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def parse_conditions(block: Any) -> tuple[Condition, ...]:
    if not block:
        return ()
    if not isinstance(block, dict):
        raise PolicyError("Condition must be an object")
    out: list[Condition] = []
    for operator, pairs in block.items():
        if not isinstance(pairs, dict):
            raise PolicyError(f"Condition operator {operator} must map keys to values")
        for key, values in pairs.items():
            out.append(Condition(str(operator), str(key), _as_tuple(values)))
    return tuple(out)


_IAM_VARIABLE = re.compile(r"\$\{(?:[\w-]+:[\w/.-]+|[*?$])\}")


def replace_expressions(text: str) -> tuple[str, bool]:
    """Replace each Terraform `${...}` expression with `*`. Returns (text, changed).

    IAM policy variables such as `${aws:username}` are kept: AWS fills them in, not Terraform.
    """
    if "${" not in text:
        return text, False
    out: list[str] = []
    changed = False
    i = 0
    while i < len(text):
        variable = _IAM_VARIABLE.match(text, i)
        if variable:
            out.append(variable.group(0))
            i = variable.end()
        elif text.startswith("${", i):
            changed = True
            depth = 0
            j = i + 1
            while j < len(text):
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            out.append("*")
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out), changed


def _clean(values: tuple[str, ...], *, variables: bool = False) -> tuple[tuple[str, ...], bool]:
    """Replace Terraform expressions. With `variables`, IAM policy variables become `*` too:
    in an action or a resource a variable can stand for any text."""
    cleaned: list[str] = []
    changed = False
    for value in values:
        text, hit = replace_expressions(value)
        if variables:
            text = _IAM_VARIABLE.sub("*", text)
        cleaned.append(text)
        changed = changed or hit
    return tuple(cleaned), changed


def make_statement(
    *,
    effect: str,
    sid: str = "",
    actions: tuple[str, ...] = (),
    not_actions: tuple[str, ...] = (),
    resources: tuple[str, ...] = (),
    not_resources: tuple[str, ...] = (),
    conditions: tuple[Condition, ...] = (),
    line: int | None = None,
    file: str = "",
) -> Statement:
    """Build a Statement and replace Terraform expressions in its values with `*`."""
    flags: list[bool] = []
    fields: list[tuple[str, ...]] = []
    for values in (actions, not_actions, resources, not_resources):
        cleaned, hit = _clean(values, variables=True)
        fields.append(cleaned)
        flags.append(hit)
    clean_conditions: list[Condition] = []
    for cond in conditions:
        cleaned, hit = _clean(cond.values)
        flags.append(hit or "${" in cond.key)
        clean_conditions.append(Condition(cond.operator, cond.key, cleaned))
    return Statement(
        effect=effect,
        sid=sid,
        actions=fields[0],
        not_actions=fields[1],
        resources=fields[2],
        not_resources=fields[3],
        conditions=tuple(clean_conditions),
        line=line,
        file=file,
        unresolved=any(flags),
    )


def statement_from_json(raw: Any, *, line: int | None = None) -> Statement:
    if not isinstance(raw, dict):
        raise PolicyError("a Statement entry must be an object")
    effect = raw.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise PolicyError(f"Effect must be Allow or Deny, got {effect!r}")
    if ("Action" in raw) == ("NotAction" in raw):
        raise PolicyError("a statement needs exactly one of Action and NotAction")
    return make_statement(
        effect=effect,
        sid=str(raw.get("Sid", "")),
        actions=_as_tuple(raw.get("Action")),
        not_actions=_as_tuple(raw.get("NotAction")),
        resources=_as_tuple(raw.get("Resource")),
        not_resources=_as_tuple(raw.get("NotResource")),
        conditions=parse_conditions(raw.get("Condition")),
        line=line,
    )


def statements_from_document(doc: Any, *, line: int | None = None) -> list[Statement]:
    """Read the statements of an IAM policy document (already decoded from JSON)."""
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"not valid JSON: {exc.msg}") from exc
    if not isinstance(doc, dict) or "Statement" not in doc:
        raise PolicyError("a policy document needs a Statement")
    raw = doc["Statement"]
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise PolicyError("Statement must be an object or a list")
    return [statement_from_json(item, line=line) for item in raw]
