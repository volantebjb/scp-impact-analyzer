"""Compare identity policy Allow statements with SCP Deny statements.

For each Allow statement and each Deny statement of the SCPs:

1. Do the actions overlap? (`Action` / `NotAction` on both sides, with wildcards)
2. Do the resources overlap? (`Resource` / `NotResource`)
"""

from __future__ import annotations

from dataclasses import dataclass

from . import wildcard
from .model import Statement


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
