"""Read IAM identities and identity policies from `terraform show -json <plan>` output.

A plan has every module expanded and most policy JSON already rendered. Values that are
only known after apply (for example the ARN of a new policy) are linked with the
`references` of the plan's `configuration` section.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .inventory import InventoryBuilder
from .model import (
    Identity,
    IdentityKind,
    Inventory,
    PolicyDoc,
    PolicyError,
    statements_from_document,
)

_INDEX = re.compile(r"\[[^\]]*\]")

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


def is_plan_json(path: Path) -> bool:
    if path.suffix.lower() != ".json" or not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError, UnicodeDecodeError:
        return False
    return isinstance(data, dict) and "planned_values" in data


def config_address(address: str) -> str:
    """`module.a["x"].aws_iam_role.r[0]` -> `module.a.aws_iam_role.r`."""
    return _INDEX.sub("", address)


def load_plan(path: Path) -> Inventory:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "planned_values" not in data:
        raise PolicyError(f"{path}: not a Terraform plan JSON (no planned_values)")
    return _PlanReader(data, path.name).read()


class _PlanReader:
    def __init__(self, data: dict[str, Any], file: str) -> None:
        self.file = file
        self.b = InventoryBuilder()
        self.resources: list[dict[str, Any]] = []
        _collect(data["planned_values"].get("root_module", {}), self.resources)
        self.resources = [r for r in self.resources if r.get("mode", "managed") == "managed"]
        self.expressions: dict[str, dict[str, Any]] = {}
        _collect_config(data.get("configuration", {}).get("root_module", {}), "", self.expressions)
        # Planned addresses grouped by configuration address, for count and for_each
        self.instances: dict[str, list[str]] = {}
        for res in self.resources:
            self.instances.setdefault(config_address(res["address"]), []).append(res["address"])

    def read(self) -> Inventory:
        for res in self.resources:
            if res["type"] in _IDENTITY_TYPES:
                self._identity(res)
        for res in self.resources:
            if res["type"] == "aws_iam_policy":
                values = res.get("values") or {}
                self._policy(res, values.get("policy"), values.get("name") or res["name"], True)
        for res in self.resources:
            self._links(res)
        return self.b.build()

    def _identity(self, res: dict[str, Any]) -> None:
        values = res.get("values") or {}
        self.b.add_identity(
            Identity(
                kind=_IDENTITY_TYPES[res["type"]],
                address=res["address"],
                name=values.get("name"),
                path=values.get("path") or "/",
                file=self.file,
            )
        )

    def _links(self, res: dict[str, Any]) -> None:
        rtype = res["type"]
        values = res.get("values") or {}
        if rtype in _INLINE_TYPES:
            self._inline_policy(res, values)
        elif rtype in _ATTACH_TYPES:
            attr, kind = _ATTACH_TYPES[rtype]
            idents = self._identities(res, attr, values.get(attr), kind)
            self._attach(res, values.get("policy_arn"), idents)
        elif rtype == "aws_iam_policy_attachment":
            self._policy_attachment(res, values)
        elif rtype == "aws_iam_role":
            self._role_extras(res, values)
        elif rtype == "aws_iam_group_membership":
            groups = self._identities(res, "group", values.get("group"), IdentityKind.GROUP)
            users = [
                self.b.identity_by_name(IdentityKind.USER, u) for u in values.get("users") or []
            ]
            self._memberships(groups, users)
        elif rtype == "aws_iam_user_group_membership":
            users = self._identities(res, "user", values.get("user"), IdentityKind.USER)
            groups = [
                self.b.identity_by_name(IdentityKind.GROUP, g) for g in values.get("groups") or []
            ]
            self._memberships(groups, users)

    def _inline_policy(self, res: dict[str, Any], values: dict[str, Any]) -> None:
        attr, kind = _INLINE_TYPES[res["type"]]
        key = self._policy(res, values.get("policy"), values.get("name") or res["name"])
        for ident in self._identities(res, attr, values.get(attr), kind):
            if key:
                self.b.link(key, ident)

    def _policy_attachment(self, res: dict[str, Any], values: dict[str, Any]) -> None:
        idents: list[str] = []
        for attr, kind in (
            ("roles", IdentityKind.ROLE),
            ("users", IdentityKind.USER),
            ("groups", IdentityKind.GROUP),
        ):
            names = values.get(attr) or []
            idents.extend(self.b.identity_by_name(kind, name) for name in names)
            if not names:
                idents.extend(self._ref_targets(res, attr, f"aws_iam_{kind.value}"))
        self._attach(res, values.get("policy_arn"), idents)

    def _role_extras(self, res: dict[str, Any], values: dict[str, Any]) -> None:
        for i, inline in enumerate(values.get("inline_policy") or []):
            if not inline.get("policy"):
                continue
            key = self._policy(
                res,
                inline["policy"],
                inline.get("name") or f"{res['name']}-inline-{i}",
                key=f"{res['address']}.inline_policy[{i}]",
            )
            if key:
                self.b.link(key, res["address"])
        for arn in values.get("managed_policy_arns") or []:
            self._attach(res, arn, [res["address"]])

    def _memberships(self, groups: list[str], users: list[str]) -> None:
        for group in groups:
            for user in users:
                self.b.add_membership(group, user)

    def _policy(
        self,
        res: dict[str, Any],
        policy: Any,
        name: str,
        standalone: bool = False,
        *,
        key: str | None = None,
    ) -> str | None:
        key = key or res["address"]
        if not policy:
            self.b.skip(f"{res['address']}: policy is only known after apply")
            return None
        try:
            statements = statements_from_document(policy)
        except PolicyError as exc:
            self.b.skip(f"{res['address']}: {exc}")
            return None
        doc = PolicyDoc(name=name, statements=statements, file=self.file, address=key)
        self.b.add_policy(key, doc, standalone=standalone)
        return key

    def _identities(
        self, res: dict[str, Any], attr: str, value: Any, kind: IdentityKind
    ) -> list[str]:
        if isinstance(value, str) and value:
            name = value.rsplit("/", 1)[-1] if value.startswith("arn:") else value
            for key, ident in self.b.identities.items():
                if ident.kind is kind and ident.name == name:
                    return [key]
            return [self.b.identity_by_name(kind, name)]
        found = self._ref_targets(res, attr, f"aws_iam_{kind.value}")
        if not found:
            self.b.skip(f"{res['address']}: {attr} is only known after apply")
        return found

    def _attach(self, res: dict[str, Any], arn: Any, idents: list[str]) -> None:
        keys: list[str] = []
        if isinstance(arn, str) and arn:
            key = self.b.policy_by_arn(arn)
            if key:
                keys.append(key)
        else:
            keys = [
                k
                for k in self._ref_targets(res, "policy_arn", "aws_iam_policy")
                if k in self.b.policies
            ]
            if not keys:
                self.b.skip(f"{res['address']}: policy_arn is only known after apply")
        for key in keys:
            for ident in idents:
                self.b.link(key, ident)

    def _ref_targets(self, res: dict[str, Any], attr: str, rtype: str) -> list[str]:
        """Planned addresses of the `rtype` resources that `attr` references."""
        caddr = config_address(res["address"])
        expr = self.expressions.get(caddr, {}).get(attr)
        if not isinstance(expr, dict):
            return []
        module = caddr.rsplit(f"{res['type']}.", 1)[0]
        out: list[str] = []
        for ref in expr.get("references", []):
            parts = ref.split(".")
            if len(parts) > 1 and parts[0] == rtype:
                target = config_address(f"{module}{parts[0]}.{parts[1]}")
                for planned in self.instances.get(target, []):
                    if planned not in out:
                        out.append(planned)
        return out


def _collect(module: dict[str, Any], out: list[dict[str, Any]]) -> None:
    out.extend(module.get("resources", []))
    for child in module.get("child_modules", []):
        _collect(child, out)


def _collect_config(module: dict[str, Any], prefix: str, out: dict[str, dict[str, Any]]) -> None:
    for res in module.get("resources", []):
        out[f"{prefix}{res['address']}"] = res.get("expressions", {})
    for name, call in (module.get("module_calls") or {}).items():
        _collect_config(call.get("module", {}), f"{prefix}module.{name}.", out)
