"""Offline, fixture-backed Maven registry metadata provider."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from typing import Any
from uuid import UUID

from standalone_evidence_collector.providers.context import ProviderContext, ResourceLimitExceededError
from standalone_evidence_collector.providers.models import (
    ObservationBatch,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
)
from standalone_evidence_collector.providers.normalization import ProviderOutputError
from standalone_evidence_collector.serialization.canonical import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


MAVEN_REGISTRY_METADATA_PROVIDER_ID = "maven-registry-metadata"
MAVEN_REGISTRY_METADATA_PROVIDER_VERSION = "0.1.0"
SUPPORTED_PREDICATES = (
    "repository.url",
    "repository.distribution",
    "repository.channel",
    "package.available_version",
    "package.repository",
    "repository.version_available",
    "repository.package_available",
    "artifact.url",
)
ALLOWED_OPERATIONS = frozenset()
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
_REPOSITORY_FIELDS = frozenset({"url", "distribution", "channel"})
_VERSION_FIELDS = frozenset({"available_version", "artifact_url"})
_AVAILABILITY_FIELDS = frozenset({"version_available", "package_available"})


class MavenRegistryMetadataInputError(ProviderOutputError):
    """Supplied Maven metadata is malformed or incomplete at a required boundary."""


def _deterministic_uuid(seed: Any) -> str:
    digest = bytearray(
        hashlib.sha256(
            canonical_bytes({"provider": MAVEN_REGISTRY_METADATA_PROVIDER_ID, "seed": seed})
        ).digest()[:16]
    )
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _non_empty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MavenRegistryMetadataInputError(f"{field} must be a non-empty string")
    return value


def _uuid(value: Any, field: str) -> str:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise MavenRegistryMetadataInputError(str(exc)) from exc
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _non_empty_string(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MavenRegistryMetadataInputError(f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise MavenRegistryMetadataInputError(f"{field} must include an explicit UTC offset")
    return value


def _locator(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise MavenRegistryMetadataInputError("provenance.locator must be a mapping")
    allowed = {"kind", "value", "start", "end", "fragment"}
    if set(value) - allowed:
        raise MavenRegistryMetadataInputError("provenance.locator contains unsupported fields")
    kind = value.get("kind")
    if kind not in _LOCATOR_KINDS:
        raise MavenRegistryMetadataInputError("provenance.locator.kind is unsupported")
    result = {"kind": kind, "value": _non_empty_string(value.get("value"), "provenance.locator.value")}
    if kind in {"line_range", "byte_range", "command_output_range"}:
        for name in ("start", "end"):
            if not isinstance(value.get(name), int) or isinstance(value[name], bool) or value[name] < 0:
                raise MavenRegistryMetadataInputError(
                    f"provenance.locator.{name} must be a non-negative integer"
                )
            result[name] = value[name]
    elif "start" in value or "end" in value:
        raise MavenRegistryMetadataInputError("provenance.locator ranges are unsupported for this locator kind")
    if "fragment" in value:
        if not isinstance(value["fragment"], str):
            raise MavenRegistryMetadataInputError("provenance.locator.fragment must be a string")
        result["fragment"] = value["fragment"]
    return result


def _provenance(record: Mapping[str, Any], field: str) -> tuple[dict[str, Any], tuple[str, ...]]:
    value = record.get("provenance")
    if not isinstance(value, Mapping):
        raise MavenRegistryMetadataInputError(f"{field}.provenance must be a mapping")
    required = (
        "source_identity_id",
        "acquisition_event_id",
        "snapshot_identity_id",
        "content_identity_id",
        "locator",
    )
    for name in required:
        if name not in value:
            raise MavenRegistryMetadataInputError(f"{field}.provenance.{name} is required")
    result = {
        name: _uuid(value[name], f"{field}.provenance.{name}")
        for name in required
        if name != "locator"
    }
    result["locator"] = _locator(value["locator"])
    evidence_ids = record.get("evidence_reference_ids", value.get("evidence_reference_ids"))
    if not isinstance(evidence_ids, (list, tuple)) or not evidence_ids:
        raise MavenRegistryMetadataInputError(f"{field}.evidence_reference_ids must be non-empty")
    normalized = tuple(sorted({_uuid(item, f"{field}.evidence_reference_ids[{index}]") for index, item in enumerate(evidence_ids)}))
    if len(normalized) != len(evidence_ids):
        raise MavenRegistryMetadataInputError(f"{field}.evidence_reference_ids must not contain duplicates")
    return result, normalized


def _mapping(value: Any, field: str, allowed: frozenset[str]) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise MavenRegistryMetadataInputError(f"{field} must be a mapping")
    if set(value) - allowed:
        raise MavenRegistryMetadataInputError(f"{field} contains unsupported fields")
    return value


def _preflight_records(
    inputs: Mapping[str, Any],
    work_package: ProviderWorkPackage,
    context: ProviderContext | None,
) -> tuple[Mapping[str, Any], ...]:
    records = inputs.get("metadata_records")
    if not isinstance(records, (list, tuple)):
        raise MavenRegistryMetadataInputError("inputs.metadata_records must be a bounded list or tuple")
    for resource in ("candidates", "candidate_expansions"):
        remaining = getattr(work_package.limits, f"max_{resource}") - getattr(
            work_package.limits, f"used_{resource}"
        )
        if len(records) > remaining:
            raise ResourceLimitExceededError(f"{resource} limit exceeded")
    if context is not None:
        context.consume("candidates", len(records))
        context.consume("candidate_expansions", len(records))
    normalized: list[Mapping[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise MavenRegistryMetadataInputError(f"metadata_records[{index}] must be a mapping")
        normalized.append(record)
    return tuple(normalized)


def _consume_resource_usage(
    inputs: Mapping[str, Any],
    work_package: ProviderWorkPackage,
    context: ProviderContext | None,
) -> None:
    usage = inputs.get("resource_usage", {})
    if usage is None:
        usage = {}
    if not isinstance(usage, Mapping):
        raise MavenRegistryMetadataInputError("inputs.resource_usage must be a mapping")
    for resource in ("network_requests", "download_bytes", "snapshot_bytes"):
        amount = usage.get(resource, 0)
        if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0:
            raise MavenRegistryMetadataInputError(f"inputs.resource_usage.{resource} must be a non-negative integer")
        maximum = getattr(work_package.limits, f"max_{resource}")
        used = getattr(work_package.limits, f"used_{resource}")
        if used + amount > maximum:
            raise ResourceLimitExceededError(f"{resource} limit exceeded")
        if context is not None:
            context.consume(resource, amount)


def _validate_linkage(record: Mapping[str, Any], work_package: ProviderWorkPackage, field: str) -> str:
    for name, expected in (
        ("request_id", work_package.request_id),
        ("task_id", work_package.task_id),
        ("attempt_id", work_package.attempt_id),
        ("origin_attempt_id", work_package.attempt_id),
    ):
        if name in record and record[name] != expected:
            raise MavenRegistryMetadataInputError(f"{field}.{name} does not match the work package")
    component_ref = record.get("component_ref", record.get("subject_ref"))
    return _uuid(component_ref, f"{field}.component_ref")


def _repository(record: Mapping[str, Any], field: str) -> Mapping[str, Any]:
    repository = _mapping(record.get("repository"), f"{field}.repository", _REPOSITORY_FIELDS)
    for name in _REPOSITORY_FIELDS:
        if repository.get(name) is not None:
            _non_empty_string(repository[name], f"{field}.repository.{name}")
    if repository.get("distribution") is not None and repository["distribution"].casefold() != "maven":
        raise MavenRegistryMetadataInputError(f"{field}.repository.distribution must be maven")
    return repository


def _version_metadata(record: Mapping[str, Any], field: str) -> Mapping[str, Any]:
    metadata = _mapping(record.get("version_metadata"), f"{field}.version_metadata", _VERSION_FIELDS)
    for name in _VERSION_FIELDS:
        if metadata.get(name) is not None:
            _non_empty_string(metadata[name], f"{field}.version_metadata.{name}")
    return metadata


def _candidate_availability(record: Mapping[str, Any], field: str) -> Mapping[str, Any]:
    availability = _mapping(
        record.get("candidate_availability"),
        f"{field}.candidate_availability",
        _AVAILABILITY_FIELDS,
    )
    for name in _AVAILABILITY_FIELDS:
        if availability.get(name) is not None and not isinstance(availability[name], bool):
            raise MavenRegistryMetadataInputError(f"{field}.candidate_availability.{name} must be a boolean")
    return availability


def _typed_value(value: Any, predicate: str) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"value_type": "string", "value": str(value).lower()}
    value_type = "version" if predicate == "package.available_version" else "string"
    return {"value_type": value_type, "value": value}


def _observation(
    *,
    task_id: str,
    attempt_id: str,
    component_ref: str,
    repository_url: str | None,
    predicate: str,
    value: Any,
    observed_at: str,
    provenance: Mapping[str, Any],
    evidence_ids: tuple[str, ...],
) -> dict[str, Any]:
    key_material = {
        "subject_ref": component_ref,
        "predicate": predicate,
        "repository_url": repository_url,
    }
    return {
        "observation_id": _deterministic_uuid(
            {"kind": "observation", "attempt_id": attempt_id, **key_material}
        ),
        "observation_key": deterministic_hash_key(key_material, key_type="observation"),
        "predicate": predicate,
        "value": _typed_value(value, predicate),
        "status": "OBSERVED",
        "observed_at": observed_at,
        "origin_attempt_id": attempt_id,
        "subject_ref": component_ref,
        "provenance": deepcopy(dict(provenance)),
        "evidence_references": list(evidence_ids),
    }


def _warning(
    *,
    task_id: str,
    attempt_id: str,
    component_ref: str,
    repository_url: str | None,
    predicate: str,
    observed_at: str,
    evidence_ids: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "warning_id": _deterministic_uuid(
            {
                "kind": "missing_evidence",
                "task_id": task_id,
                "attempt_id": attempt_id,
                "component_ref": component_ref,
                "repository_url": repository_url,
                "predicate": predicate,
            }
        ),
        "code": "UNKNOWN_VALUE",
        "message": f"{predicate} is unavailable in supplied Maven metadata",
        "occurred_at": observed_at,
        "task_id": task_id,
        "evidence_reference_ids": list(evidence_ids),
    }


class MavenRegistryMetadataProvider:
    """Translate bounded caller-supplied Maven metadata without performing I/O."""

    def collect(self, context: ProviderContext | None, work_package: ProviderWorkPackage) -> ProviderResult:
        if not isinstance(work_package.inputs, Mapping):
            raise MavenRegistryMetadataInputError("work package inputs must be a mapping")
        if not set(work_package.requested_predicates) <= set(SUPPORTED_PREDICATES):
            unsupported = sorted(set(work_package.requested_predicates) - set(SUPPORTED_PREDICATES))
            raise MavenRegistryMetadataInputError(f"unsupported requested predicates: {unsupported}")
        inputs = work_package.inputs
        records = _preflight_records(inputs, work_package, context)
        _consume_resource_usage(inputs, work_package, context)

        observations: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        raw_snapshot_ids: set[str] = set()
        seen_keys: set[tuple[str, str | None, str]] = set()
        fields = (
            ("url", "repository", "repository.url"),
            ("url", "repository", "package.repository"),
            ("distribution", "repository", "repository.distribution"),
            ("channel", "repository", "repository.channel"),
            ("available_version", "version_metadata", "package.available_version"),
            ("artifact_url", "version_metadata", "artifact.url"),
            ("version_available", "candidate_availability", "repository.version_available"),
            ("package_available", "candidate_availability", "repository.package_available"),
        )
        for index, record in enumerate(records):
            field = f"metadata_records[{index}]"
            component_ref = _validate_linkage(record, work_package, field)
            repository = _repository(record, field)
            version_metadata = _version_metadata(record, field)
            availability = _candidate_availability(record, field)
            provenance, evidence_ids = _provenance(record, field)
            observed_at = _timestamp(record.get("observed_at"), f"{field}.observed_at")
            raw_snapshot_ids.add(provenance["snapshot_identity_id"])
            repository_url = repository.get("url")
            for name, section_name, predicate in fields:
                if predicate not in work_package.requested_predicates:
                    continue
                section = {
                    "repository": repository,
                    "version_metadata": version_metadata,
                    "candidate_availability": availability,
                }[section_name]
                value = section.get(name)
                key = (component_ref, repository_url, predicate)
                if key in seen_keys:
                    raise MavenRegistryMetadataInputError(f"{field} duplicates {predicate} for component/repository")
                seen_keys.add(key)
                if value is None:
                    warnings.append(
                        _warning(
                            task_id=work_package.task_id,
                            attempt_id=work_package.attempt_id,
                            component_ref=component_ref,
                            repository_url=repository_url,
                            predicate=predicate,
                            observed_at=observed_at,
                            evidence_ids=evidence_ids,
                        )
                    )
                    continue
                observations.append(
                    _observation(
                        task_id=work_package.task_id,
                        attempt_id=work_package.attempt_id,
                        component_ref=component_ref,
                        repository_url=repository_url,
                        predicate=predicate,
                        value=value,
                        observed_at=observed_at,
                        provenance=provenance,
                        evidence_ids=evidence_ids,
                    )
                )

        observations.sort(key=lambda item: (item["subject_ref"], item["predicate"], item["observation_id"]))
        warnings.sort(key=lambda item: item["warning_id"])
        status = "FAILED" if not observations else ("PARTIAL" if warnings else "COLLECTED")
        output = ObservationBatch(tuple(observations))
        result_seed = {
            "task_id": work_package.task_id,
            "attempt_id": work_package.attempt_id,
            "observations": observations,
            "warnings": warnings,
            "raw_snapshot_ids": sorted(raw_snapshot_ids),
        }
        return ProviderResult(
            provider_result_id=_deterministic_uuid({"kind": "provider_result", **result_seed}),
            task_id=work_package.task_id,
            attempt_id=work_package.attempt_id,
            provider_name=MAVEN_REGISTRY_METADATA_PROVIDER_ID,
            provider_version=MAVEN_REGISTRY_METADATA_PROVIDER_VERSION,
            status=status,
            output=output,
            raw_snapshot_ids=tuple(sorted(raw_snapshot_ids)),
            warnings=tuple(warnings),
            elapsed_seconds=0.0,
        )


def maven_registry_metadata_spec() -> ProviderSpec:
    return ProviderSpec(
        provider_id=MAVEN_REGISTRY_METADATA_PROVIDER_ID,
        provider_version=MAVEN_REGISTRY_METADATA_PROVIDER_VERSION,
        provider_kind="registry",
        provider=MavenRegistryMetadataProvider(),
        supported_predicates=SUPPORTED_PREDICATES,
        allowed_operations=ALLOWED_OPERATIONS,
        timeout_seconds=1,
    )


MAVEN_REGISTRY_METADATA_PROVIDER = maven_registry_metadata_spec()
MAVEN_REGISTRY_METADATA_SPEC = MAVEN_REGISTRY_METADATA_PROVIDER
PROVIDER_SPEC = MAVEN_REGISTRY_METADATA_PROVIDER
provider_spec = maven_registry_metadata_spec


__all__ = [
    "ALLOWED_OPERATIONS",
    "MAVEN_REGISTRY_METADATA_PROVIDER",
    "MAVEN_REGISTRY_METADATA_PROVIDER_ID",
    "MAVEN_REGISTRY_METADATA_PROVIDER_VERSION",
    "MAVEN_REGISTRY_METADATA_SPEC",
    "MavenRegistryMetadataInputError",
    "MavenRegistryMetadataProvider",
    "PROVIDER_SPEC",
    "SUPPORTED_PREDICATES",
    "maven_registry_metadata_spec",
    "provider_spec",
]

