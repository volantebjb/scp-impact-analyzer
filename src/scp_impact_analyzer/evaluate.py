"""Compare identity policy Allow statements with SCP Deny statements.

For each Allow statement and each Deny statement of the SCPs:

1. Do the actions overlap? (`Action` / `NotAction` on both sides, with wildcards)
2. Do the resources overlap? (`Resource` / `NotResource`)
3. Do the Deny conditions hold for this principal? Each condition is TRUE, FALSE or
   UNKNOWN. Conditions are joined with AND, so one FALSE means the Deny never applies.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from . import wildcard
from .model import UNKNOWN_ACCOUNT, Condition, Identity, IdentityKind, Statement


class Tri(Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Settings:
    account_id: str | None = None
    regions: tuple[str, ...] = ()


@dataclass
class Context:
    """What the tool knows about a request made by one principal."""

    values: dict[str, tuple[str, ...]]

    @classmethod
    def for_principal(cls, identity: Identity | None, settings: Settings) -> Context:
        account = settings.account_id
        if identity is None:
            # A role or user of this account, never the root user
            arn = f"arn:aws:iam::{account or UNKNOWN_ACCOUNT}:*/*"
        else:
            arn = identity.arn_pattern(account)
        values: dict[str, tuple[str, ...]] = {
            "aws:principalarn": (arn,),
            "aws:principalaccount": (account or UNKNOWN_ACCOUNT,),
            "aws:principalisawsservice": ("false",),
            "aws:requestedregion": settings.regions or ("*",),
        }
        if identity is not None:
            kind = identity.kind
            values["aws:principaltype"] = (
                ("User",) if kind is not IdentityKind.ROLE else ("AssumedRole",)
            )
        return cls(values)


@dataclass
class ConditionResult:
    state: Tri
    notes: list[str]
    unknown_keys: list[str]


def evaluate_conditions(conditions: tuple[Condition, ...], ctx: Context) -> ConditionResult:
    notes: list[str] = []
    unknown: list[str] = []
    results: list[Tri] = []
    for cond in conditions:
        state, note = _condition(cond, ctx)
        results.append(state)
        label = f"{cond.operator} {cond.key}"
        if state is Tri.FALSE:
            notes.append(f"{label}: does not hold for this principal ({note})")
        elif state is Tri.UNKNOWN:
            notes.append(f"{label}: decided at request time ({note})")
            unknown.append(cond.key.lower())
    if Tri.FALSE in results:
        return ConditionResult(Tri.FALSE, [n for n in notes if "does not hold" in n], [])
    if Tri.UNKNOWN in results:
        return ConditionResult(Tri.UNKNOWN, notes, unknown)
    return ConditionResult(Tri.TRUE, notes, [])


def _condition(cond: Condition, ctx: Context) -> tuple[Tri, str]:
    op = cond.operator
    lower = op.lower()
    key = cond.key.lower()
    if lower.startswith(("foranyvalue:", "forallvalues:")):
        return Tri.UNKNOWN, "multi-value operator"
    if_exists = lower.endswith("ifexists")
    base = lower[: -len("ifexists")] if if_exists else lower
    present = ctx.values.get(key)
    if base == "null":
        if present is None:
            return Tri.UNKNOWN, "key may or may not be in the request"
        wants_absent = any(v.lower() == "true" for v in cond.values)
        return (Tri.FALSE if wants_absent else Tri.TRUE), "key is always in the request"
    if present is None:
        return Tri.UNKNOWN, "value not known offline"
    if any("${" in v for v in cond.values):
        return Tri.UNKNOWN, "policy variable in value"
    per_value = {v: _one(base, v, cond.values) for v in present}
    states = set(per_value.values())
    if states == {Tri.TRUE}:
        return Tri.TRUE, f"value {', '.join(present)}"
    if states == {Tri.FALSE}:
        return Tri.FALSE, f"value {', '.join(present)}"
    return Tri.UNKNOWN, f"value {', '.join(present)} is not fully known"


def _one(base: str, value: str, wanted: tuple[str, ...]) -> Tri:
    negate = "not" in base
    positive = base.replace("not", "")
    if positive in ("stringequals", "bool"):
        state = _equals(value, wanted, ignore_case=positive == "bool")
    elif positive == "stringequalsignorecase":
        state = _equals(value, wanted, ignore_case=True)
    elif positive in ("stringlike", "arnlike", "arnequals"):
        state = _like(value, wanted)
    else:
        return Tri.UNKNOWN
    if negate and state is not Tri.UNKNOWN:
        state = Tri.FALSE if state is Tri.TRUE else Tri.TRUE
    return state


def _equals(value: str, wanted: tuple[str, ...], *, ignore_case: bool) -> Tri:
    if not wildcard.has_wildcard(value):
        norm = value.lower() if ignore_case else value
        options = {w.lower() if ignore_case else w for w in wanted}
        return Tri.TRUE if norm in options else Tri.FALSE
    if any(wildcard.matches(w, value, ignore_case=ignore_case) for w in wanted):
        return Tri.UNKNOWN
    return Tri.FALSE


def _like(value: str, wanted: tuple[str, ...]) -> Tri:
    if any(_arn_aware(wildcard.contains, w, value) for w in wanted):
        return Tri.TRUE
    if any(_arn_aware(wildcard.intersects, w, value) for w in wanted):
        return Tri.UNKNOWN
    return Tri.FALSE


def _arn_aware(test: Callable[[str, str], bool], pattern: str, value: str) -> bool:
    """Apply `test` to each of the six ARN parts, as ArnLike does.

    A `*` in the account part then cannot reach into the resource part, so
    `arn:aws:iam::*:root` does not match a role ARN.
    """
    if pattern.startswith("arn:") and value.startswith("arn:"):
        left, right = pattern.split(":", 5), value.split(":", 5)
        if len(left) == len(right) == 6:
            return all(test(a, b) for a, b in zip(left, right, strict=True))
    return test(pattern, value)


@dataclass
class Overlap:
    parts: list[str]
    full: bool


def action_overlap(allow: Statement, deny: Statement) -> Overlap | None:
    ic = True
    parts: list[str] = []
    if allow.actions:
        covered = 0
        for a in allow.actions:
            hit, full = _pattern_vs_deny(a, deny.actions, deny.not_actions, parts, ignore_case=ic)
            covered += 1 if hit and full else 0
        if not parts:
            return None
        return Overlap(_unique(parts), covered == len(allow.actions))
    if deny.actions:
        for d in deny.actions:
            if not any(wildcard.contains(x, d, ignore_case=ic) for x in allow.not_actions):
                parts.append(d)
        return Overlap(_unique(parts), False) if parts else None
    if deny.not_actions:
        return Overlap(["* (outside both NotAction lists)"], False)
    return None


def resource_overlap(allow: Statement, deny: Statement) -> Overlap | None:
    allowed = allow.resources or (() if allow.not_resources else ("*",))
    denied = deny.resources or (() if deny.not_resources else ("*",))
    parts: list[str] = []
    if allowed:
        covered = 0
        for r in allowed:
            hit, full = _pattern_vs_deny(r, denied, deny.not_resources, parts, ignore_case=False)
            covered += 1 if hit and full else 0
        if not parts:
            return None
        return Overlap(_unique(parts), covered == len(allowed))
    if denied:
        for d in denied:
            if not any(wildcard.contains(x, d) for x in allow.not_resources):
                parts.append(d)
        return Overlap(_unique(parts), False) if parts else None
    return Overlap(["* (outside both NotResource lists)"], False)


def _pattern_vs_deny(
    pattern: str,
    denied: tuple[str, ...],
    not_denied: tuple[str, ...],
    parts: list[str],
    *,
    ignore_case: bool,
) -> tuple[bool, bool]:
    """Add the blocked part of `pattern` to `parts`. Returns (blocked, fully blocked)."""
    if denied:
        if any(wildcard.contains(d, pattern, ignore_case=ignore_case) for d in denied):
            parts.append(pattern)
            return True, True
        hit = False
        for d in denied:
            if not wildcard.intersects(pattern, d, ignore_case=ignore_case):
                continue
            hit = True
            if wildcard.contains(pattern, d, ignore_case=ignore_case):
                parts.append(d)
            else:
                parts.append(f"{pattern} & {d}")
        return hit, False
    if any(wildcard.contains(n, pattern, ignore_case=ignore_case) for n in not_denied):
        return False, False
    partial = [n for n in not_denied if wildcard.intersects(n, pattern, ignore_case=ignore_case)]
    if partial:
        parts.append(f"{pattern} (except {', '.join(partial)})")
        return True, False
    parts.append(pattern)
    return True, True


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))
