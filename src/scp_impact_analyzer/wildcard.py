"""Set logic for IAM wildcard patterns.

IAM patterns use `*` (any run of characters, also empty) and `?` (exactly one character).
A pattern stands for a set of strings. To compare two statements without real AWS calls,
we need three questions on those sets:

- `matches(text, pattern)`: is one concrete string in the set?
- `intersects(a, b)`: is there at least one string in both sets?
- `contains(outer, inner)`: is every string of `inner` also in `outer`?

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


def intersects(a: str, b: str, *, ignore_case: bool = False) -> bool:
    """True when at least one string matches both patterns."""
    return _intersects(normalize(a, ignore_case=ignore_case), normalize(b, ignore_case=ignore_case))


def contains(outer: str, inner: str, *, ignore_case: bool = False) -> bool:
    """True when every string that matches `inner` also matches `outer`.

    `inner` is read as a sequence of symbols where its `*` and `?` are tokens. A `*` in
    `outer` can stand for any run of tokens, a `?` in `outer` for one token that is not `*`.
    With both patterns in canonical form this is exact for the patterns IAM uses.
    """
    return _match(
        normalize(inner, ignore_case=ignore_case),
        normalize(outer, ignore_case=ignore_case),
        literal=False,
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


@lru_cache(maxsize=65536)
def _intersects(a: str, b: str) -> bool:
    # Product of the two pattern automata. A state is (i, j): the next pattern position in
    # each. `*` may be left (epsilon) or may eat a character and stay. Two moves can be
    # joined when some character fits both.
    start = (0, 0)
    seen = {start}
    stack = [start]
    while stack:
        i, j = stack.pop()
        if i == len(a) and j == len(b):
            return True
        nexts: list[tuple[int, int]] = []
        if i < len(a) and a[i] == "*":
            nexts.append((i + 1, j))
        if j < len(b) and b[j] == "*":
            nexts.append((i, j + 1))
        if i < len(a) and j < len(b):
            ca, cb = a[i], b[j]
            ni = i if ca == "*" else i + 1
            nj = j if cb == "*" else j + 1
            if ca in _WILD or cb in _WILD or ca == cb:
                nexts.append((ni, nj))
        for state in nexts:
            if state not in seen:
                seen.add(state)
                stack.append(state)
    return False
