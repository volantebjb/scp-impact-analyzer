"""Collects identities, policies and the links between them, then builds an Inventory.

Both Terraform readers (HCL source and plan JSON) feed this builder, so the linking rules
live in one place.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Attachment, Identity, IdentityKind, Inventory, PolicyDoc

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"


@dataclass
class InventoryBuilder:
    identities: dict[str, Identity] = field(default_factory=dict)
    policies: dict[str, PolicyDoc] = field(default_factory=dict)
    links: list[tuple[str, str]] = field(default_factory=list)
    memberships: list[tuple[str, str]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    # Policies that are only ever used through a link (inline policies) are always analyzed;
    # standalone managed policies are analyzed even when nothing attaches them.
    standalone: set[str] = field(default_factory=set)

    def add_identity(self, identity: Identity) -> None:
        self.identities[identity.address] = identity

    def add_policy(self, key: str, policy: PolicyDoc, *, standalone: bool = False) -> None:
        self.policies[key] = policy
        if standalone:
            self.standalone.add(key)

    def link(self, policy_key: str, identity_key: str) -> None:
        self.links.append((policy_key, identity_key))

    def add_membership(self, group_key: str, user_key: str) -> None:
        self.memberships.append((group_key, user_key))

    def skip(self, message: str) -> None:
        if message not in self.skipped:
            self.skipped.append(message)

    def identity_by_name(self, kind: IdentityKind, name: str) -> str:
        """Key of the identity with this literal name. Unknown names get a new identity.

        A role named in an attachment but created outside this code still has a known ARN.
        """
        for key, identity in self.identities.items():
            if identity.kind is kind and identity.name == name:
                return key
        key = f"external.{kind.value}.{name}"
        if key not in self.identities:
            self.identities[key] = Identity(kind=kind, address=key, name=name)
        return key

    def policy_by_arn(self, arn: str) -> str | None:
        if arn.startswith(AWS_MANAGED_PREFIX):
            self.skip(f"AWS managed policy not analyzed (text is not in the code): {arn}")
            return None
        name = arn.rsplit("/", 1)[-1]
        for key, policy in self.policies.items():
            if key in self.standalone and policy.name == name:
                return key
        self.skip(f"policy ARN not found in the code: {arn}")
        return None

    def build(self) -> Inventory:
        self._set_members()
        by_policy = self._identities_by_policy()
        attachments: list[Attachment] = []
        for key, policy in self.policies.items():
            linked = by_policy.get(key, [])
            if linked or key in self.standalone:
                attachments.append(Attachment(policy=policy, identities=linked))
        return Inventory(
            attachments=attachments,
            identities=list(self.identities.values()),
            skipped=list(self.skipped),
        )

    def _set_members(self) -> None:
        members: dict[str, list[str]] = {}
        for group_key, user_key in self.memberships:
            members.setdefault(group_key, [])
            if user_key not in members[group_key]:
                members[group_key].append(user_key)
        for group_key, users in members.items():
            group = self.identities.get(group_key)
            if group is not None:
                group.members = users

    def _identities_by_policy(self) -> dict[str, list[Identity]]:
        by_policy: dict[str, list[Identity]] = {}
        for policy_key, identity_key in self.links:
            identity = self.identities.get(identity_key)
            if identity is None or policy_key not in self.policies:
                continue
            targets = [identity]
            if identity.kind is IdentityKind.GROUP and identity.members:
                targets = [self.identities[m] for m in identity.members if m in self.identities]
            bucket = by_policy.setdefault(policy_key, [])
            for target in targets:
                if target not in bucket:
                    bucket.append(target)
        return by_policy
