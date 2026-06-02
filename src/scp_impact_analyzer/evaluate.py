"""Compare identity policy Allow statements with SCP Deny statements.

For each identity (role, user, or the unknown principal of an unattached policy), each Allow
statement of its policies, and each Deny statement of the SCPs:

1. Do the actions overlap? (`Action` / `NotAction` on both sides, with wildcards)
2. Do the resources overlap? (`Resource` / `NotResource`)
3. Do the Deny conditions hold for this principal? Each condition is TRUE, FALSE or
   UNKNOWN. Conditions are joined with AND, so one FALSE means the Deny never applies.

Only statements that pass 1 and 2 and are not FALSE in 3 become findings.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, StrEnum

from . import wildcard
from .model import (
    UNKNOWN_ACCOUNT,
    Condition,
    Identity,
    IdentityKind,
    Inventory,
    PolicyDoc,
    Statement,
)


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Tri(Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"
    # True for some of the known values and false for the others, for example a Region
    # deny that fires in one of the Regions the workload uses. Certain, but not everywhere.
    PARTIAL = "partial"


# Condition keys a caller can satisfy by how it sends the request (TLS, MFA, encryption
# header, tags, IMDSv2). A Deny that waits only on these is a change in how the workload
# calls AWS, not a lost permission, so it is LOW.
CALLER_CONTROLLED_KEYS = frozenset(
    {
        "aws:securetransport",
        "aws:multifactorauthpresent",
        "aws:multifactorauthage",
        "aws:tagkeys",
        "s3:x-amz-server-side-encryption",
        "s3:x-amz-server-side-encryption-aws-kms-key-id",
        "s3:x-amz-acl",
        "ec2:metadatahttptokens",
        "ec2:roledelivery",
        "ec2:encrypted",
        "rds:storageencrypted",
    }
)
CALLER_CONTROLLED_PREFIXES = ("aws:requesttag/",)
ARN_PARTS = 6

_NARROWING_OPERATORS = {
    "stringequals",
    "stringlike",
    "stringequalsignorecase",
    "arnequals",
    "arnlike",
    "bool",
}


@dataclass(frozen=True)
class Settings:
    account_id: str | None = None
    regions: tuple[str, ...] = ()


@dataclass
class Context:
    """What the tool knows about a request made by one principal."""

    values: dict[str, tuple[str, ...]]

    @classmethod
    def for_principal(
        cls, identity: Identity | None, settings: Settings, allow: Statement
    ) -> Context:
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
        # The Allow statement's own conditions narrow the request: an Allow that only works
        # in us-east-1 can only be blocked by a Deny that fires in us-east-1.
        for cond in allow.conditions:
            op = cond.operator.lower()
            if op not in _NARROWING_OPERATORS or not cond.values:
                continue
            key = cond.key.lower()
            new = tuple(cond.values)
            if key in values:
                kept = tuple(v for v in values[key] if any(wildcard.intersects(v, n) for n in new))
                new = kept or new
            values[key] = new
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
        elif state is Tri.PARTIAL:
            notes.append(f"{label}: {note}")
        elif state is Tri.UNKNOWN:
            notes.append(f"{label}: decided at request time ({note})")
            unknown.append(cond.key.lower())
    if Tri.FALSE in results:
        return ConditionResult(Tri.FALSE, [n for n in notes if "does not hold" in n], [])
    if Tri.UNKNOWN in results:
        return ConditionResult(Tri.UNKNOWN, notes, unknown)
    if Tri.PARTIAL in results:
        return ConditionResult(Tri.PARTIAL, notes, [])
    return ConditionResult(Tri.TRUE, notes, [])


def _condition(cond: Condition, ctx: Context) -> tuple[Tri, str]:
    lower = cond.operator.lower()
    if lower.startswith(("foranyvalue:", "forallvalues:")):
        return Tri.UNKNOWN, "multi-value operator"
    base = lower.removesuffix("ifexists")
    present = ctx.values.get(cond.key.lower())
    if base == "null":
        return _null(cond, present)
    if present is None:
        return Tri.UNKNOWN, "value not known offline"
    if any("${" in v for v in cond.values):
        return Tri.UNKNOWN, "policy variable in value"
    return _combine({v: _one(base, v, cond.values) for v in present})


def _null(cond: Condition, present: tuple[str, ...] | None) -> tuple[Tri, str]:
    if present is None:
        return Tri.UNKNOWN, "key may or may not be in the request"
    wants_absent = any(v.lower() == "true" for v in cond.values)
    return (Tri.FALSE if wants_absent else Tri.TRUE), "key is always in the request"


def _combine(per_value: dict[str, Tri]) -> tuple[Tri, str]:
    states = set(per_value.values())
    listed = ", ".join(per_value)
    if states in ({Tri.TRUE}, {Tri.FALSE}):
        return states.pop(), f"value {listed}"
    if Tri.UNKNOWN not in states:
        hit = [v for v, st in per_value.items() if st is Tri.TRUE]
        return Tri.PARTIAL, "holds only for " + ", ".join(hit)
    return Tri.UNKNOWN, f"value {listed} is not fully known"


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
        left = pattern.split(":", ARN_PARTS - 1)
        right = value.split(":", ARN_PARTS - 1)
        if len(left) == len(right) == ARN_PARTS:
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
        parts.extend(
            d
            for d in deny.actions
            if not any(wildcard.contains(x, d, ignore_case=ic) for x in allow.not_actions)
        )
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
        parts.extend(
            d for d in denied if not any(wildcard.contains(x, d) for x in allow.not_resources)
        )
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


@dataclass
class Finding:
    severity: Severity
    scp: str
    scp_sid: str
    scp_file: str
    policy: str
    policy_address: str
    file: str
    line: int | None
    statement: str
    principals: list[str]
    actions: list[str]
    resources: list[str]
    conditional: bool
    notes: list[str] = field(default_factory=list)

    @property
    def rule_id(self) -> str:
        return f"{self.scp}/{self.scp_sid}"


@dataclass
class Exemption:
    scp: str
    scp_sid: str
    policy_address: str
    statement: str
    principal: str
    reason: str


@dataclass
class Result:
    findings: list[Finding]
    exemptions: list[Exemption]
    skipped: list[str]
    policies: int
    statements: int
    scp_statements: int

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)


def _principals(identities: list[Identity]) -> list[Identity | None]:
    return list(identities) if identities else [None]


def _principal_label(identity: Identity | None, settings: Settings) -> str:
    if identity is None:
        return "(not attached in this code)"
    return identity.arn_pattern(settings.account_id)


def analyze(inventory: Inventory, scps: list[PolicyDoc], settings: Settings) -> Result:
    denies = [(scp, i, st) for scp in scps for i, st in enumerate(scp.statements) if st.is_deny]
    report = _Report(settings, skipped=list(inventory.skipped))
    allow_count = 0
    for attachment in inventory.attachments:
        for idx, allow in enumerate(attachment.policy.statements):
            if not allow.is_allow:
                continue
            allow_count += 1
            for identity in _principals(attachment.identities):
                if identity is not None and identity.path.startswith("/aws-service-role/"):
                    report.skipped.append(
                        f"{identity.address}: service-linked role, SCPs do not apply"
                    )
                    continue
                report.check(attachment.policy, (idx, allow), identity, denies)
    ordered = sorted(
        report.findings.values(),
        key=lambda f: (f.severity.rank, f.scp, f.scp_sid, f.file, f.line or 0, f.statement),
    )
    return Result(
        findings=ordered,
        exemptions=report.exemptions,
        skipped=_unique(report.skipped),
        policies=len(inventory.attachments),
        statements=allow_count,
        scp_statements=len(denies),
    )


@dataclass
class _Report:
    settings: Settings
    skipped: list[str]
    findings: dict[tuple[object, ...], Finding] = field(default_factory=dict)
    exemptions: list[Exemption] = field(default_factory=list)

    def check(
        self,
        policy: PolicyDoc,
        numbered: tuple[int, Statement],
        identity: Identity | None,
        denies: list[tuple[PolicyDoc, int, Statement]],
    ) -> None:
        idx, allow = numbered
        ctx = Context.for_principal(identity, self.settings, allow)
        principal = _principal_label(identity, self.settings)
        for scp, sidx, deny in denies:
            actions = action_overlap(allow, deny)
            resources = resource_overlap(allow, deny)
            if actions is None or resources is None:
                continue
            cond = evaluate_conditions(deny.conditions, ctx)
            if cond.state is Tri.FALSE:
                self.exemptions.append(
                    Exemption(
                        scp=scp.name,
                        scp_sid=deny.label(sidx),
                        policy_address=policy.address,
                        statement=allow.label(idx),
                        principal=principal,
                        reason="; ".join(cond.notes),
                    )
                )
                continue
            self._add(
                Finding(
                    severity=_severity(cond, actions.full and resources.full),
                    scp=scp.name,
                    scp_sid=deny.label(sidx),
                    scp_file=scp.file,
                    policy=policy.name,
                    policy_address=policy.address,
                    file=allow.file or policy.file,
                    line=allow.line or policy.line,
                    statement=allow.label(idx),
                    principals=[principal],
                    actions=actions.parts,
                    resources=resources.parts,
                    conditional=cond.state is Tri.UNKNOWN,
                    notes=_notes(cond, allow),
                )
            )

    def _add(self, finding: Finding) -> None:
        # One finding per conflict, with every principal that hits it
        key = (
            finding.policy_address,
            finding.statement,
            finding.rule_id,
            finding.severity,
            tuple(finding.actions),
            tuple(finding.notes),
        )
        existing = self.findings.setdefault(key, finding)
        if finding.principals[0] not in existing.principals:
            existing.principals.extend(finding.principals)


def _notes(cond: ConditionResult, allow: Statement) -> list[str]:
    notes = list(cond.notes)
    if allow.unresolved:
        notes.append("some values are Terraform expressions; the tool read them as *")
    if allow.conditions:
        notes.append("the Allow statement has its own conditions")
    return notes


def _severity(cond: ConditionResult, full: bool) -> Severity:
    if cond.state is Tri.TRUE:
        return Severity.CRITICAL if full else Severity.HIGH
    if cond.state is Tri.PARTIAL:
        return Severity.HIGH
    if cond.unknown_keys and all(
        k in CALLER_CONTROLLED_KEYS or k.startswith(CALLER_CONTROLLED_PREFIXES)
        for k in cond.unknown_keys
    ):
        return Severity.LOW
    return Severity.MEDIUM
