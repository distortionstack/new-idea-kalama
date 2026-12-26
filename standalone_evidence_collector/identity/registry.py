"""Small, in-memory identity registry for the Evidence Collector initial slice."""

from __future__ import annotations

from copy import deepcopy
from collections.abc import Mapping
import re
from typing import Any
from uuid import uuid4

from standalone_evidence_collector.validation.identifiers import (
    deterministic_hash_key,
    is_uuid_v4,
    validate_uuid_v4,
)


SUBJECT_KINDS = frozenset(
    {"target", "image", "container", "finding", "component", "component_instance", "candidate", "resource"}
)
IMAGE_IDENTITY_FIELDS = frozenset(
    {
        "trivy_artifact_id",
        "local_image_id",
        "registry_manifest_digest",
        "registry_index_digest",
    }
)
IMAGE_IDENTITY_ALIASES = {
    "trivy_artifact_id": ("trivy_artifact_id", "artifact_id", "artifactid"),
    "local_image_id": ("local_image_id", "image_id"),
    "registry_manifest_digest": ("registry_manifest_digest", "manifest_digest"),
    "registry_index_digest": ("registry_index_digest", "index_digest"),
}
CANDIDATE_TYPES = frozenset(
    {"package", "dependency", "artifact", "base_image", "source", "runtime", "vulnerability", "other"}
)
RESOURCE_TYPES = frozenset(
    {"file", "directory", "image", "container", "package", "artifact", "repository", "endpoint", "command", "other"}
)
CANDIDATE_OPTIONAL_FIELDS = frozenset(
    {"ecosystem", "namespace", "name", "version", "purl", "external_identifiers"}
)
PURL_RE = re.compile(r"^pkg:[a-z0-9.+-]+/[^\s]+$")


class IdentityError(ValueError):
    """Base error for invalid identity operations."""


class InvalidIdentityError(IdentityError):
    """Raised when an identity does not satisfy the v1 shape."""


class IdentityConflictError(IdentityError):
    """Raised when an operation would silently collide or merge identities."""


class UnknownIdentityError(IdentityError):
    """Raised when a referenced identity is not registered."""


def deterministic_identity_key(value: Mapping[str, Any], *, key_type: str) -> dict[str, Any]:
    """Return the frozen-contract object form of a deterministic identity key."""

    if key_type not in {"candidate", "resource"}:
        raise InvalidIdentityError("key_type must be candidate or resource")
    if not isinstance(value, Mapping) or not value:
        raise InvalidIdentityError("identity material must be a non-empty mapping")
    return deterministic_hash_key(dict(value), key_type=key_type)


def image_identity_fields(value: Mapping[str, Any]) -> dict[str, Any]:
    """Return image identity fields without treating their values as interchangeable."""

    if not isinstance(value, Mapping):
        return {}
    result: dict[str, Any] = {}
    sources = [value]
    nested = value.get("image_identity")
    if isinstance(nested, Mapping):
        sources.insert(0, nested)
    for field, aliases in IMAGE_IDENTITY_ALIASES.items():
        present = [source[name] for source in sources for name in aliases if name in source]
        if not present:
            continue
        if any(item != present[0] for item in present[1:]):
            raise IdentityConflictError(f"image identity conflicts for field: {field}")
        result[field] = present[0]
    if "digest" in value:
        result["digest"] = value["digest"]
    return result


def _new_uuid(value: str | None, field: str) -> str:
    if value is None:
        return str(uuid4())
    if not is_uuid_v4(value):
        raise InvalidIdentityError(f"{field} must be a canonical UUID_V4")
    return value


def _key_index(key: Mapping[str, Any]) -> tuple[str, str, str]:
    digest = key["digest"]
    return key["key_type"], key["canonical_form"], digest["value"]


def _copy(value: Any) -> Any:
    return deepcopy(value)


class IdentityRegistry:
    """An explicit, non-persistent registry for subjects, candidates, and resources."""

    def __init__(self) -> None:
        self._subjects: dict[str, dict[str, Any]] = {}
        self._subject_keys: dict[tuple[str, str, str], str] = {}
        self._proposals: set[str] = set()
        self._discoveries: dict[str, str] = {}
        self._aliases: dict[str, str] = {}
        self._candidates: dict[str, dict[str, Any]] = {}
        self._candidate_keys: dict[tuple[str, str, str], str] = {}
        self._resources: dict[str, dict[str, Any]] = {}
        self._resource_keys: dict[tuple[str, str, str], str] = {}

    @staticmethod
    def _check_kind(subject_kind: str) -> None:
        if subject_kind not in SUBJECT_KINDS:
            raise InvalidIdentityError(f"unsupported subject_kind: {subject_kind}")

    def register_subject(
        self,
        subject_kind: str,
        identity: Mapping[str, Any],
        *,
        display_name: str | None = None,
        attributes: Mapping[str, Any] | None = None,
        subject_id: str | None = None,
        _allow_key_collision: bool = False,
    ) -> dict[str, Any]:
        """Register a confirmed subject; duplicate keys are rejected, never deduplicated."""

        self._check_kind(subject_kind)
        if not isinstance(identity, Mapping) or not identity:
            raise InvalidIdentityError("identity must be a non-empty mapping")
        if display_name is not None and (not isinstance(display_name, str) or not display_name):
            raise InvalidIdentityError("display_name must be a non-empty string")
        if attributes is not None and not isinstance(attributes, Mapping):
            raise InvalidIdentityError("attributes must be a mapping")
        subject_id = _new_uuid(subject_id, "subject_id")
        key = deterministic_identity_key(
            {"kind": subject_kind, **dict(identity)},
            key_type="resource" if subject_kind == "resource" else "candidate",
        )
        index = _key_index(key)
        if index in self._subject_keys and not _allow_key_collision:
            raise IdentityConflictError("subject identity key is already registered")
        if subject_id in self._subjects:
            raise IdentityConflictError("subject_id is already registered")
        record: dict[str, Any] = {
            "subject_id": subject_id,
            "subject_kind": subject_kind,
            "identity_key": key,
        }
        if display_name is not None:
            record["display_name"] = display_name
        if attributes is not None:
            record["attributes"] = _copy(dict(attributes))
        self._subjects[subject_id] = record
        if not _allow_key_collision:
            self._subject_keys[index] = subject_id
        return _copy(record)

    def propose_subject(
        self,
        subject_kind: str,
        attributes: Mapping[str, Any],
        *,
        discovery_ref: str | None = None,
        display_name: str | None = None,
        identity: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create an isolated discovered subject; this operation never merges an existing one."""

        self._check_kind(subject_kind)
        if not isinstance(attributes, Mapping):
            raise InvalidIdentityError("attributes must be a mapping")
        discovery_ref = _new_uuid(discovery_ref, "discovery_ref")
        if discovery_ref in self._discoveries:
            raise IdentityConflictError("discovery_ref is already bound")
        material = identity if identity is not None else attributes
        record = self.register_subject(
            subject_kind,
            material,
            display_name=display_name,
            attributes=attributes,
            subject_id=None,
            _allow_key_collision=True,
        )
        self._proposals.add(record["subject_id"])
        self._discoveries[discovery_ref] = record["subject_id"]
        record["discovery_ref"] = discovery_ref
        self._subjects[record["subject_id"]]["discovery_ref"] = discovery_ref
        return {
            "discovery_ref": discovery_ref,
            "subject_kind": subject_kind,
            "attributes": _copy(dict(attributes)),
        }

    def bind_subject(self, proposal: Mapping[str, Any] | str, subject_id: str) -> dict[str, Any]:
        """Explicitly bind a proposal to an existing compatible subject."""

        proposal_id = self._proposal_id(proposal)
        target_id = self._resolve_id(subject_id)
        if target_id == proposal_id:
            raise IdentityConflictError("a proposal cannot bind to itself")
        source = self._subjects[proposal_id]
        target = self._subjects[target_id]
        if source["subject_kind"] != target["subject_kind"] or source["identity_key"] != target["identity_key"]:
            raise IdentityConflictError("proposal and target have conflicting identities")
        self._proposals.remove(proposal_id)
        self._aliases[proposal_id] = target_id
        for discovery_ref, discovered_id in tuple(self._discoveries.items()):
            if discovered_id == proposal_id:
                self._discoveries[discovery_ref] = target_id
        del self._subjects[proposal_id]
        return _copy(target)

    def merge_subjects(self, subject_id: str, other_subject_id: str) -> dict[str, Any]:
        """Perform an explicit, compatible subject merge through the registry."""

        left_id = self._resolve_id(subject_id)
        right_id = self._resolve_id(other_subject_id)
        if left_id == right_id:
            return _copy(self._subjects[left_id])
        left, right = self._subjects[left_id], self._subjects[right_id]
        if left["subject_kind"] != right["subject_kind"] or left["identity_key"] != right["identity_key"]:
            raise IdentityConflictError("subjects have conflicting identities")
        if right_id in self._proposals:
            return self.bind_subject(right_id, left_id)
        if left_id in self._proposals:
            return self.bind_subject(left_id, right_id)
        raise IdentityConflictError("merging confirmed subjects requires an explicit collision decision")

    def subject(self, subject_id: str) -> dict[str, Any]:
        return _copy(self._subjects[self._resolve_id(subject_id)])

    def subject_for_discovery(self, discovery_ref: str) -> dict[str, Any]:
        try:
            return self.subject(self._discoveries[discovery_ref])
        except KeyError as exc:
            raise UnknownIdentityError(f"unknown discovery_ref: {discovery_ref}") from exc

    def register_candidate(
        self,
        candidate_type: str,
        display_name: str,
        *,
        identity: Mapping[str, Any] | None = None,
        candidate_id: str | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        if candidate_type not in CANDIDATE_TYPES:
            raise InvalidIdentityError(f"unsupported candidate_type: {candidate_type}")
        if not isinstance(display_name, str) or not display_name:
            raise InvalidIdentityError("display_name must be a non-empty string")
        if identity is not None and (not isinstance(identity, Mapping) or not identity):
            raise InvalidIdentityError("identity must be a non-empty mapping")
        merged = dict(identity or {})
        for name, value in fields.items():
            if name not in CANDIDATE_OPTIONAL_FIELDS:
                raise InvalidIdentityError(f"unsupported candidate field: {name}")
            if name in merged and merged[name] != value:
                raise IdentityConflictError(f"candidate identity conflicts for field: {name}")
            merged[name] = value
        for name, value in merged.items():
            if name not in CANDIDATE_OPTIONAL_FIELDS:
                raise InvalidIdentityError(f"unsupported candidate identity field: {name}")
            self._validate_candidate_field(name, value)
        if not merged:
            raise InvalidIdentityError("candidate requires explicit identity material")
        candidate_id = _new_uuid(candidate_id, "candidate_id")
        key = deterministic_identity_key(merged, key_type="candidate")
        index = _key_index(key)
        if index in self._candidate_keys or candidate_id in self._candidates:
            raise IdentityConflictError("candidate identity collides with an existing record")
        record: dict[str, Any] = {
            "candidate_id": candidate_id,
            "candidate_key": key,
            "candidate_type": candidate_type,
            "display_name": display_name,
        }
        record.update(_copy(merged))
        self._candidates[candidate_id] = record
        self._candidate_keys[index] = candidate_id
        return _copy(record)

    @staticmethod
    def _validate_candidate_field(name: str, value: Any) -> None:
        if name in {"ecosystem", "namespace", "name", "version"}:
            if not isinstance(value, str) or not value:
                raise InvalidIdentityError(f"candidate field {name} must be a non-empty string")
        elif name == "purl":
            if not isinstance(value, str) or not PURL_RE.fullmatch(value):
                raise InvalidIdentityError("candidate field purl has an invalid value")
        elif name == "external_identifiers":
            if (
                not isinstance(value, list)
                or any(not isinstance(item, str) or not item for item in value)
                or len(value) != len(set(value))
            ):
                raise InvalidIdentityError("candidate field external_identifiers must be unique non-empty strings")

    def register_resource(
        self,
        resource_type: str,
        locator: Mapping[str, Any],
        *,
        candidate_id: str | None = None,
        identity: Mapping[str, Any] | None = None,
        resource_id: str | None = None,
        media_type: str | None = None,
        label: str | None = None,
    ) -> dict[str, Any]:
        if resource_type not in RESOURCE_TYPES:
            raise InvalidIdentityError(f"unsupported resource_type: {resource_type}")
        if not isinstance(locator, Mapping) or not locator:
            raise InvalidIdentityError("locator must be a non-empty mapping")
        if candidate_id is not None and candidate_id not in self._candidates:
            raise UnknownIdentityError(f"unknown candidate_id: {candidate_id}")
        resource_id = _new_uuid(resource_id, "resource_id")
        key = deterministic_identity_key(
            dict(identity) if identity is not None else dict(locator), key_type="resource"
        )
        index = _key_index(key)
        if index in self._resource_keys or resource_id in self._resources:
            raise IdentityConflictError("resource identity collides with an existing record")
        record: dict[str, Any] = {
            "resource_id": resource_id,
            "resource_key": key,
            "resource_type": resource_type,
            "locator": _copy(dict(locator)),
        }
        if candidate_id is not None:
            record["candidate_id"] = candidate_id
        if media_type is not None:
            record["media_type"] = media_type
        if label is not None:
            record["label"] = label
        self._resources[resource_id] = record
        self._resource_keys[index] = resource_id
        return _copy(record)

    def link_resource(self, resource_id: str, candidate_id: str) -> dict[str, Any]:
        resource_id = self._resolve_resource_id(resource_id)
        if candidate_id not in self._candidates:
            raise UnknownIdentityError(f"unknown candidate_id: {candidate_id}")
        resource = self._resources[resource_id]
        current = resource.get("candidate_id")
        if current is not None and current != candidate_id:
            raise IdentityConflictError("resource is already linked to another candidate")
        resource["candidate_id"] = candidate_id
        return _copy(resource)

    def candidate(self, candidate_id: str) -> dict[str, Any]:
        try:
            return _copy(self._candidates[candidate_id])
        except KeyError as exc:
            raise UnknownIdentityError(f"unknown candidate_id: {candidate_id}") from exc

    def resource(self, resource_id: str) -> dict[str, Any]:
        return _copy(self._resources[self._resolve_resource_id(resource_id)])

    def find_candidate(self, candidate_key: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return self.candidate(self._candidate_keys[_key_index(candidate_key)])
        except KeyError as exc:
            raise UnknownIdentityError("unknown candidate key") from exc

    def find_resource(self, resource_key: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return self.resource(self._resource_keys[_key_index(resource_key)])
        except KeyError as exc:
            raise UnknownIdentityError("unknown resource key") from exc

    def resources_for_candidate(self, candidate_id: str) -> tuple[dict[str, Any], ...]:
        if candidate_id not in self._candidates:
            raise UnknownIdentityError(f"unknown candidate_id: {candidate_id}")
        return tuple(_copy(item) for item in self._resources.values() if item.get("candidate_id") == candidate_id)

    def records(self) -> dict[str, list[dict[str, Any]]]:
        """Return contract-shaped records without exposing mutable registry state."""

        return {
            "subjects": [_copy(item) for subject_id, item in self._subjects.items() if subject_id not in self._proposals],
            "candidates": [_copy(item) for item in self._candidates.values()],
            "resources": [_copy(item) for item in self._resources.values()],
        }

    def _resolve_id(self, subject_id: str) -> str:
        current = subject_id
        seen: set[str] = set()
        while current in self._aliases:
            if current in seen:
                raise IdentityConflictError("identity alias cycle")
            seen.add(current)
            current = self._aliases[current]
        if current not in self._subjects:
            raise UnknownIdentityError(f"unknown subject_id: {subject_id}")
        return current

    def _proposal_id(self, value: Mapping[str, Any] | str) -> str:
        if isinstance(value, Mapping):
            discovery_ref = value.get("discovery_ref")
            if not isinstance(discovery_ref, str):
                raise InvalidIdentityError("proposal requires a discovery_ref")
            value = discovery_ref
        if value in self._discoveries:
            proposal_id = self._discoveries[value]
        else:
            proposal_id = self._resolve_id(value)
        if proposal_id not in self._proposals:
            raise IdentityConflictError("only a provider proposal can be bound")
        return proposal_id

    def _resolve_resource_id(self, value: str) -> str:
        if value not in self._resources:
            raise UnknownIdentityError(f"unknown resource_id: {value}")
        return value


__all__ = [
    "CANDIDATE_TYPES",
    "IMAGE_IDENTITY_FIELDS",
    "RESOURCE_TYPES",
    "SUBJECT_KINDS",
    "IdentityConflictError",
    "IdentityError",
    "IdentityRegistry",
    "InvalidIdentityError",
    "UnknownIdentityError",
    "deterministic_identity_key",
    "image_identity_fields",
]
