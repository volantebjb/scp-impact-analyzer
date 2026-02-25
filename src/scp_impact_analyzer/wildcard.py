"""Set logic for IAM wildcard patterns.

IAM patterns use `*` (any run of characters, also empty) and `?` (exactly one character).
A pattern stands for a set of strings. To compare two statements without real AWS calls,
we ask questions on those sets:

- `matches(text, pattern)`: is one concrete string in the set?

Action names are case-insensitive in IAM, ARNs and condition values are not, so every
function takes `ignore_case`.
"""

from __future__ import annotations

from functools import lru_cache

_WILD = "*?"


def normalize(pattern: str, *, ignore_case: bool = False) -> str:
    """Return a canonical form: `**` becomes `*` and in every wildcard run `?` comes first.

    `*?` and `?*` match the same strings. A canonical form lets `contains` compare them.
    """
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch in _WILD:
            j = i
            while j < len(pattern) and pattern[j] in _WILD:
                j += 1
            run = pattern[i:j]
            out.append("?" * run.count("?") + ("*" if "*" in run else ""))
            i = j
        else:
            out.append(ch)
            i += 1
    text = "".join(out)
    return text.lower() if ignore_case else text


def has_wildcard(pattern: str) -> bool:
    return any(ch in _WILD for ch in pattern)


def matches(text: str, pattern: str, *, ignore_case: bool = False) -> bool:
    """True when the concrete string `text` is in the set of `pattern`."""
    return _match(
        _norm_text(text, ignore_case), normalize(pattern, ignore_case=ignore_case), literal=True
    )


def _norm_text(text: str, ignore_case: bool) -> str:
    return text.lower() if ignore_case else text


@lru_cache(maxsize=65536)
def _match(text: str, pattern: str, *, literal: bool) -> bool:
    # Dynamic programming over (position in text, position in pattern).
    # When `literal` is False, `*` and `?` in `text` are symbols that only a pattern `*`
    # (or, for `?`, a pattern `?`) may consume.
    n, m = len(text), len(pattern)
    row = [False] * (m + 1)
    row[0] = True
    for j in range(1, m + 1):
        row[j] = row[j - 1] and pattern[j - 1] == "*"
    for i in range(1, n + 1):
        ch = text[i - 1]
        new = [False] * (m + 1)
        for j in range(1, m + 1):
            p = pattern[j - 1]
            if p == "*":
                new[j] = new[j - 1] or row[j]
            elif p == "?":
                new[j] = row[j - 1] and (literal or ch != "*")
            else:
                new[j] = row[j - 1] and ch == p and (literal or ch not in _WILD)
        row = new
    return row[m]
