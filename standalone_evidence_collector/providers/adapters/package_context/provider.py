"""Map supplied package-manager evidence to v1 package-context observations.

The adapter deliberately does not discover, create, bind, or merge identities.
Every subject and supporting identity must already be referenced by the work
package and is checked through the read-only provider identity view.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from typing import Any
from uuid import UUID

from standalone_evidence_collector.providers.models import (
    ObservationBatch,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
)
from standalone_evidence_collector.serialization.canonical import canonical_bytes
from standalone_evidence_collector.validation.identifiers import (
    deterministic_hash_key,
    validate_uuid_v4,
)


PACKAGE_CONTEXT_PROVIDER_ID = "package-context"
PACKAGE_CONTEXT_PROVIDER_VERSION = "0.1.0"
PACKAGE_CONTEXT_SUPPORTED_PREDICATES = (
    "package.installed_version",
    "package.manager",
    "package.repository",
)

_LOCATOR_KINDS = frozenset(
    {
        "uri",
        "file_path",
        "json_pointer",
        "json_path",
        "line_range",
        "byte_range",
        "command_output_range",
        "provider_record",
    }
)
_MANAGER_ALIASES = {
    "deb": "dpkg",
    "debian": "dpkg",
    "apt": "dpkg",
    "apt-get": "dpkg",
    "dpkg": "dpkg",
    "apk": "apk",
}
_FIELD_ALIASES = {
    "name": ("name", "package", "package_name", "P", "Package"),
    "version": ("installed_version", "version", "V", "Version", "InstalledVersion"),
    "manager": ("package_manager", "manager", "PackageManager", "Manager"),
    "repository": ("repository", "repo", "Repository", "repository_url", "source_repository"),
}


class PackageContextValidationError(ValueError):
    """Package evidence cannot be safely mapped to a v1 observation."""


def _deterministic_uuid(seed: Any) -> str:
    """Return a stable UUID_V4-shaped identifier for a typed canonical seed."""

    digest = bytearray(hashlib.sha256(canonical_bytes({"provider": PACKAGE_CONTEXT_PROVIDER_ID, "seed": seed})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _non_empty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PackageContextValidationError(f"{field} must be a non-empty string")
    return value


def _uuid(value: Any, field: str) -> str:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise PackageContextValidationError(str(exc)) from exc
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _non_empty_string(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PackageContextValidationError(f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise PackageContextValidationError(f"{field} must include an explicit UTC offset")
    return value


def _locator(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise PackageContextValidationError("provenance.locator must be a mapping")
    allowed = {"kind", "value", "start", "end", "fragment"}
    if set(value) - allowed:
        raise PackageContextValidationError("provenance.locator contains unsupported fields")
    kind = value.get("kind")
    if kind not in _LOCATOR_KINDS:
        raise PackageContextValidationError("provenance.locator.kind is unsupported")
    result = {"kind": kind, "value": _non_empty_string(value.get("value"), "provenance.locator.value")}
    if kind in {"line_range", "byte_range", "command_output_range"}:
        for name in ("start", "end"):
            if not isinstance(value.get(name), int) or value[name] < 0:
                raise PackageContextValidationError(f"provenance.locator.{name} must be a non-negative integer")
            result[name] = value[name]
    elif "start" in value or "end" in value:
        raise PackageContextValidationError("provenance.locator ranges are unsupported for this locator kind")
    if "fragment" in value:
        if not isinstance(value["fragment"], str):
            raise PackageContextValidationError("provenance.locator.fragment must be a string")
        result["fragment"] = value["fragment"]
    return result


def _provenance(value: Any) -> tuple[dict[str, Any], tuple[str, ...]]:
    if not isinstance(value, Mapping):
        raise PackageContextValidationError("provenance must be a mapping")
    required = {
        "source_identity_id",
        "acquisition_event_id",
        "snapshot_identity_id",
        "content_identity_id",
        "locator",
    }
    if set(value) - required:
        raise PackageContextValidationError("provenance contains unsupported fields")
    result = {
        name: _uuid(value.get(name), f"provenance.{name}")
        for name in required - {"locator"}
    }
    result["locator"] = _locator(value.get("locator"))
    return result, ()


def _evidence_references(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise PackageContextValidationError("evidence_reference_ids must be a non-empty sequence")
    result = tuple(_uuid(item, f"evidence_reference_ids[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise PackageContextValidationError("evidence_reference_ids must not contain duplicates")
    return result


def _values(record: Mapping[str, Any], field: str) -> tuple[Any, ...]:
    values = []
    for name in _FIELD_ALIASES[field]:
        if name in record and record[name] is not None:
            values.append(record[name])
    return tuple(values)


def _one_value(record: Mapping[str, Any], field: str, *, required: bool = False) -> Any:
    values = _values(record, field)
    if not values:
        if required:
            raise PackageContextValidationError(f"package evidence is missing {field}")
        return None
    first = values[0]
    if any(item != first for item in values[1:]):
        raise PackageContextValidationError(f"package evidence contains contradictory {field} values")
    return first


def _manager(value: Any, *, field: str = "package.manager") -> str:
    value = _non_empty_string(value, field).lower()
    try:
        return _MANAGER_ALIASES[value]
    except KeyError as exc:
        raise PackageContextValidationError(f"{field} is unsupported: {value}") from exc


def _identity_ref(inputs: Mapping[str, Any], name: str, *, required: bool) -> str | None:
    aliases = (f"{name}_ref", f"{name}_id", f"{name}_identity_id")
    nested = inputs.get("identity_refs")
    values = [inputs.get(alias) for alias in aliases if inputs.get(alias) is not None]
    if isinstance(nested, Mapping) and nested.get(name) is not None:
        values.append(nested[name])
    if not values:
        if required:
            raise PackageContextValidationError(f"inputs is missing required {name}_ref")
        return None
    normalized = []
    for item in values:
        if isinstance(item, Mapping):
            if item.get("identity_kind") not in {name, "component" if name == "component" else name}:
                raise PackageContextValidationError(f"inputs.{name}_ref has the wrong identity kind")
            item = item.get("identity_id")
        normalized.append(item)
    if any(item != normalized[0] for item in normalized[1:]):
        raise PackageContextValidationError(f"inputs contains contradictory {name} references")
    return _uuid(normalized[0], f"inputs.{name}_ref")


def _record_list(inputs: Mapping[str, Any], *, limit: int) -> tuple[dict[str, Any], ...]:
    """Accept the frozen work-package shapes without interpreting free-form payloads."""

    container: Any = None
    for name in ("package_evidence", "package_context", "evidence"):
        if name in inputs:
            container = inputs[name]
            break
    if container is None and "package" in inputs:
        container = inputs["package"]
    if container is None:
        container = inputs
    shared: dict[str, Any] = {}
    if isinstance(container, Mapping):
        for name in (*_FIELD_ALIASES["manager"], *_FIELD_ALIASES["repository"], "format", "provenance", "source_provenance", "evidence_reference_ids", "evidence_references", "evidence_refs", "observed_at", "origin_attempt_id"):
            if name in container:
                shared[name] = container[name]
        raw_records = next((container[name] for name in ("records", "package_records", "items") if name in container), None)
        if raw_records is None:
            raw_records = [container]
    else:
        raw_records = container
    if not isinstance(raw_records, (list, tuple)) or not raw_records:
        raise PackageContextValidationError("package evidence records must be a non-empty sequence")
    if len(raw_records) > limit:
        raise PackageContextValidationError("package evidence records exceeds max_candidates")
    records = []
    for index, raw in enumerate(raw_records):
        if not isinstance(raw, Mapping):
            raise PackageContextValidationError(f"package evidence records[{index}] must be a mapping")
        record = deepcopy(shared)
        record.update(deepcopy(dict(raw)))
        nested = record.get("record")
        if not isinstance(nested, Mapping) and isinstance(record.get("package"), Mapping):
            nested = record.get("package")
        if isinstance(nested, Mapping):
            flattened = dict(record)
            flattened.pop("record", None)
            flattened.pop("package", None)
            flattened.update(nested)
            record = flattened
        records.append(record)
    return tuple(records)


def _read_identity(context: Any, kind: str, identity_id: str) -> Mapping[str, Any]:
    try:
        value = getattr(context.identity, kind)(identity_id)
    except (AttributeError, KeyError, LookupError, ValueError) as exc:
        raise PackageContextValidationError(f"{kind} reference is not registered: {identity_id}") from exc
    if not isinstance(value, Mapping):
        raise PackageContextValidationError(f"{kind} reference returned a malformed identity")
    return value


def _validate_linkage(context: Any, component_ref: str, candidate_ref: str | None, resource_ref: str | None) -> dict[str, str]:
    component = _read_identity(context, "subject", component_ref)
    if component.get("subject_kind") != "component":
        raise PackageContextValidationError("component_ref must reference a component subject")
    candidate = _read_identity(context, "candidate", candidate_ref) if candidate_ref else None
    if candidate is not None and candidate.get("candidate_type") != "package":
        raise PackageContextValidationError("candidate_ref must reference a package candidate")
    resource = _read_identity(context, "resource", resource_ref) if resource_ref else None
    if resource is not None:
        resource_candidate = resource.get("candidate_id")
        if candidate_ref and resource_candidate != candidate_ref:
            raise PackageContextValidationError("resource_ref is not linked to candidate_ref")
    if candidate is not None:
        candidate_key = candidate.get("candidate_key")
        component_key = component.get("identity_key")
        if isinstance(candidate_key, Mapping) and isinstance(component_key, Mapping):
            candidate_form = candidate_key.get("canonical_form")
            component_form = component_key.get("canonical_form")
            if isinstance(candidate_form, str) and isinstance(component_form, str):
                try:
                    candidate_identity = json.loads(candidate_form)
                    component_identity = json.loads(component_form)
                except json.JSONDecodeError as exc:
                    raise PackageContextValidationError("component/candidate identity key is malformed") from exc
                for field in ("purl", "name"):
                    left = candidate_identity.get(field)
                    right = component_identity.get(field)
                    if left is not None and right is not None and left != right:
                        raise PackageContextValidationError(f"component_ref and candidate_ref disagree on {field}")
    refs = {"component_ref": component_ref}
    if candidate_ref:
        refs["candidate_ref"] = candidate_ref
    if resource_ref:
        refs["resource_ref"] = resource_ref
    return refs


def _warning(code: str, message: str, occurred_at: str, *, task_id: str, attempt_id: str) -> dict[str, Any]:
    return {
        "warning_id": _deterministic_uuid(
            {
                "kind": "warning",
                "task_id": task_id,
                "attempt_id": attempt_id,
                "code": code,
                "message": message,
                "occurred_at": occurred_at,
            }
        ),
        "code": code,
        "message": message,
        "occurred_at": occurred_at,
    }


class PackageContextProvider:
    """Read-only package context adapter for APK and dpkg-style records."""

    def collect(self, context: Any, work_package: ProviderWorkPackage) -> ProviderResult:
        if not isinstance(work_package, ProviderWorkPackage):
            raise TypeError("work_package must be ProviderWorkPackage")
        unsupported = sorted(set(work_package.requested_predicates) - set(PACKAGE_CONTEXT_SUPPORTED_PREDICATES))
        if unsupported:
            raise PackageContextValidationError(f"provider does not support requested predicates: {unsupported}")
        inputs = work_package.inputs
        component_ref = _identity_ref(inputs, "component", required=True)
        candidate_ref = _identity_ref(inputs, "candidate", required=True)
        resource_ref = _identity_ref(inputs, "resource", required=True)
        refs = _validate_linkage(context, component_ref, candidate_ref, resource_ref)
        records = _record_list(inputs, limit=work_package.limits.max_candidates)

        normalized: list[dict[str, Any]] = []
        for index, record in enumerate(records):
            if record.get("origin_attempt_id") is not None:
                origin_attempt_id = _uuid(record["origin_attempt_id"], f"package evidence records[{index}].origin_attempt_id")
                if origin_attempt_id != work_package.attempt_id:
                    raise PackageContextValidationError("package evidence origin_attempt_id does not match attempt_id")
            package_name = _one_value(record, "name", required=False)
            if package_name is not None:
                _non_empty_string(package_name, f"package evidence records[{index}].name")
            version = _one_value(record, "version", required=False)
            if version is not None:
                version = _non_empty_string(version, f"package evidence records[{index}].version")
            manager_value = _one_value(record, "manager", required=False)
            if manager_value is None and record.get("format") is not None:
                manager_value = record["format"]
            manager = _manager(manager_value) if manager_value is not None else None
            repository = _one_value(record, "repository", required=False)
            if isinstance(repository, Mapping):
                repository = repository.get("url")
            if repository is not None:
                repository = _non_empty_string(repository, f"package evidence records[{index}].repository")
            provenance_value = record.get("provenance", record.get("source_provenance"))
            provenance, _ = _provenance(provenance_value)
            refs_value = record.get("evidence_reference_ids", record.get("evidence_references", record.get("evidence_refs")))
            evidence_refs = _evidence_references(refs_value)
            observed_at = _timestamp(record.get("observed_at"), f"package evidence records[{index}].observed_at")
            normalized.append(
                {
                    "name": package_name,
                    "version": version,
                    "manager": manager,
                    "repository": repository,
                    "provenance": provenance,
                    "evidence_refs": evidence_refs,
                    "observed_at": observed_at,
                }
            )

        versions = {item["version"] for item in normalized if item["version"] is not None}
        if len(versions) > 1:
            raise PackageContextValidationError("package evidence contains contradictory installed versions")
        names = {item["name"] for item in normalized if item["name"] is not None}
        if len(names) > 1:
            raise PackageContextValidationError("package evidence contains contradictory package identities")
        managers = {item["manager"] for item in normalized if item["manager"] is not None}
        if len(managers) > 1:
            raise PackageContextValidationError("package evidence contains contradictory package managers")
        repositories = {item["repository"] for item in normalized if item["repository"] is not None}
        if len(repositories) > 1:
            raise PackageContextValidationError("package evidence contains contradictory repositories")

        observations: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        observation_limit = work_package.limits.max_candidates * len(work_package.requested_predicates)
        for predicate in work_package.requested_predicates:
            field = {
                "package.installed_version": "version",
                "package.manager": "manager",
                "package.repository": "repository",
            }[predicate]
            values = [item[field] for item in normalized if item[field] is not None]
            if not values:
                warning_code = "UNKNOWN_VALUE" if field == "version" else "PARTIAL_RESULT"
                warnings.append(
                    _warning(
                        warning_code,
                        f"package context is missing {field}",
                        normalized[0]["observed_at"],
                        task_id=work_package.task_id,
                        attempt_id=work_package.attempt_id,
                    )
                )
                continue
            value = values[0]
            value_type = "version" if field == "version" else "string"
            evidence = normalized[0]
            if len(observations) >= observation_limit:
                raise PackageContextValidationError("observations exceeds max_candidates-derived limit")
            observation = {
                "observation_id": _deterministic_uuid(
                    {
                        "kind": "observation",
                        "task_id": work_package.task_id,
                        "attempt_id": work_package.attempt_id,
                        "predicate": predicate,
                        "subject_ref": component_ref,
                        "value": {"value_type": value_type, "value": value},
                        "observed_at": evidence["observed_at"],
                        "provenance": evidence["provenance"],
                        "evidence_references": evidence["evidence_refs"],
                    }
                ),
                "observation_key": deterministic_hash_key(
                    {"predicate": predicate, "subject": component_ref}, key_type="observation"
                ),
                "predicate": predicate,
                "value": {"value_type": value_type, "value": value},
                "status": "OBSERVED",
                "observed_at": evidence["observed_at"],
                "origin_attempt_id": work_package.attempt_id,
                "subject_ref": component_ref,
                "provenance": deepcopy(evidence["provenance"]),
                "evidence_references": list(evidence["evidence_refs"]),
            }
            observations.append(
                observation
            )

        metadata = dict(refs)
        if names:
            metadata["package_name"] = next(iter(names))
        status = "PARTIAL" if warnings else "COLLECTED"
        output = ObservationBatch(tuple(observations))
        raw_snapshot_ids = tuple(sorted({item["provenance"]["snapshot_identity_id"] for item in normalized}))
        provider_result_seed = {
            "kind": "provider_result",
            "task_id": work_package.task_id,
            "attempt_id": work_package.attempt_id,
            "provider_name": PACKAGE_CONTEXT_PROVIDER_ID,
            "provider_version": PACKAGE_CONTEXT_PROVIDER_VERSION,
            "status": status,
            "output": output.to_record(),
            "raw_snapshot_ids": raw_snapshot_ids,
            "warnings": warnings,
            "collection_metadata": metadata,
        }
        return ProviderResult(
            provider_result_id=_deterministic_uuid(provider_result_seed),
            task_id=work_package.task_id,
            attempt_id=work_package.attempt_id,
            provider_name=PACKAGE_CONTEXT_PROVIDER_ID,
            provider_version=PACKAGE_CONTEXT_PROVIDER_VERSION,
            status=status,
            output=output,
            raw_snapshot_ids=raw_snapshot_ids,
            warnings=tuple(warnings),
            collection_metadata=metadata,
        )


package_context_provider = PackageContextProvider()
PackageContextAdapter = PackageContextProvider
PACKAGE_CONTEXT_SPEC = ProviderSpec(
    provider_id=PACKAGE_CONTEXT_PROVIDER_ID,
    provider_version=PACKAGE_CONTEXT_PROVIDER_VERSION,
    provider_kind="package_manager",
    provider=package_context_provider,
    supported_predicates=PACKAGE_CONTEXT_SUPPORTED_PREDICATES,
    allowed_operations=frozenset({"identity.subject", "identity.candidate", "identity.resource"}),
    timeout_seconds=10,
)


__all__ = [
    "PACKAGE_CONTEXT_PROVIDER_ID",
    "PACKAGE_CONTEXT_PROVIDER_VERSION",
    "PACKAGE_CONTEXT_SPEC",
    "PACKAGE_CONTEXT_SUPPORTED_PREDICATES",
    "PackageContextAdapter",
    "PackageContextProvider",
    "PackageContextValidationError",
    "package_context_provider",
]
