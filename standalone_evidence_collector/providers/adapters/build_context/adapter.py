"""Pure, read-only adaptation of explicit build-context records."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Iterable
from uuid import UUID

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.providers.models import ObservationBatch, ProviderResult, ProviderWorkPackage
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


BUILD_CONTEXT_PROVIDER_ID = "build-context"
BUILD_CONTEXT_PROVIDER_VERSION = "0.1.0"
SUPPORTED_PREDICATES = (
    "build.command",
    "build.result",
    "dockerfile.path",
    "component.location",
    "component.ecosystem",
    "component.name",
    "component.version",
    "source.path",
    "target.image.reference",
    "target.image.digest",
)
BUILD_CONTEXT_SUPPORTED_PREDICATES = SUPPORTED_PREDICATES

_LOCATOR_KINDS = frozenset(
    {"uri", "file_path", "json_pointer", "json_path", "line_range", "byte_range", "command_output_range", "provider_record"}
)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_UUID_FIELDS = ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id")
_COMMON_FIELDS = frozenset({"provenance", "evidence_reference_ids", "evidence_references", "observed_at", "record_id"})


class BuildContextValidationError(ValueError):
    """Build-context input is malformed or unsafe to interpret."""


@dataclass(frozen=True, slots=True)
class BuildContextAdaptation:
    observations: tuple[Mapping[str, Any], ...]
    warnings: tuple[Mapping[str, Any], ...]
    raw_snapshot_ids: tuple[str, ...]
    counts: Mapping[str, int]


def _deterministic_uuid(seed: Any) -> str:
    digest = bytearray(
        hashlib.sha256(canonical_bytes({"provider": BUILD_CONTEXT_PROVIDER_ID, "seed": seed})).digest()[:16]
    )
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _string(value: Any, field: str, *, max_length: int = 4096) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length or "\x00" in value:
        raise BuildContextValidationError(f"{field} must be a bounded non-empty string")
    return value


def _path(value: Any, field: str) -> str:
    value = _string(value, field)
    if value.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", value) or "\\" in value:
        raise BuildContextValidationError(f"{field} must be a relative POSIX path")
    if any(part == ".." for part in PurePosixPath(value).parts):
        raise BuildContextValidationError(f"{field} must not traverse outside the build context")
    return value


def _uuid(value: Any, field: str) -> str:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise BuildContextValidationError(str(exc)) from exc
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _string(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BuildContextValidationError(f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise BuildContextValidationError(f"{field} must include an explicit UTC offset")
    return value


def _locator(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise BuildContextValidationError("provenance.locator must be a mapping")
    allowed = {"kind", "value", "start", "end", "fragment"}
    if set(value) - allowed:
        raise BuildContextValidationError("provenance.locator contains unsupported fields")
    kind = value.get("kind")
    if kind not in _LOCATOR_KINDS:
        raise BuildContextValidationError("provenance.locator.kind is unsupported")
    result = {"kind": kind, "value": _string(value.get("value"), "provenance.locator.value")}
    if kind in {"line_range", "byte_range", "command_output_range"}:
        for name in ("start", "end"):
            if not isinstance(value.get(name), int) or value[name] < 0 or value[name] < result.get("start", 0):
                raise BuildContextValidationError(f"provenance.locator.{name} must be a non-negative range value")
            result[name] = value[name]
        if result["end"] < result["start"]:
            raise BuildContextValidationError("provenance.locator.end must not precede start")
    elif "start" in value or "end" in value:
        raise BuildContextValidationError("provenance.locator ranges are unsupported for this locator kind")
    if "fragment" in value:
        result["fragment"] = _string(value["fragment"], "provenance.locator.fragment")
    return result


def _provenance(record: Mapping[str, Any]) -> dict[str, Any]:
    value = record.get("provenance")
    if not isinstance(value, Mapping):
        raise BuildContextValidationError("record provenance is required")
    required = set(_UUID_FIELDS) | {"locator"}
    if set(value) != required:
        raise BuildContextValidationError("record provenance must contain exactly the v1 lineage fields")
    result = {field: _uuid(value.get(field), f"provenance.{field}") for field in _UUID_FIELDS}
    result["locator"] = _locator(value.get("locator"))
    return result


def _evidence(record: Mapping[str, Any]) -> tuple[str, ...]:
    value = record.get("evidence_reference_ids", record.get("evidence_references"))
    if not isinstance(value, (list, tuple)) or not value:
        raise BuildContextValidationError("record evidence_reference_ids must be a non-empty sequence")
    result = tuple(_uuid(item, f"evidence_reference_ids[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise BuildContextValidationError("record evidence_reference_ids must not contain duplicates")
    return result


def _records(inputs: Mapping[str, Any], names: tuple[str, ...], kind: str) -> tuple[dict[str, Any], ...]:
    present = [name for name in names if name in inputs]
    if len(present) > 1:
        raise BuildContextValidationError(f"inputs contains duplicate {kind} containers")
    if not present:
        return ()
    value = inputs[present[0]]
    if not isinstance(value, (list, tuple)):
        raise BuildContextValidationError(f"{present[0]} must be a bounded list or tuple")
    result = []
    for index, record in enumerate(value):
        if not isinstance(record, Mapping):
            raise BuildContextValidationError(f"{present[0]}[{index}] must be a mapping")
        result.append(deepcopy(dict(record)))
    return tuple(result)


def _check_fields(record: Mapping[str, Any], allowed: set[str], kind: str) -> None:
    if set(record) - allowed:
        raise BuildContextValidationError(f"{kind} record contains unsupported fields")


def _record_context(record: Mapping[str, Any], kind: str) -> tuple[dict[str, Any], tuple[str, ...], str]:
    provenance = _provenance(record)
    evidence = _evidence(record)
    observed_at = _timestamp(record.get("observed_at"), f"{kind}.observed_at")
    return provenance, evidence, observed_at


def _typed(value: Any, *, value_type: str = "string") -> dict[str, Any]:
    if value_type == "digest":
        return {
            "value_type": "digest",
            "value": {"algorithm": "sha256", "encoding": "hex", "value": value.split(":", 1)[1]},
        }
    return {"value_type": value_type, "value": value}


def _warning(task_id: str, attempt_id: str, kind: str, index: int, field: str, observed_at: str) -> dict[str, Any]:
    message = f"{kind} record {index} does not provide {field}; value is UNKNOWN"
    return {
        "warning_id": _deterministic_uuid({"warning": message, "task_id": task_id, "attempt_id": attempt_id}),
        "code": "UNKNOWN_VALUE",
        "message": message,
        "occurred_at": observed_at,
        "task_id": task_id,
    }


def _observation(
    *,
    predicate: str,
    value: dict[str, Any],
    subject_kind: str,
    subject_attributes: Mapping[str, Any],
    record_kind: str,
    record_index: int,
    provenance: Mapping[str, Any],
    evidence: tuple[str, ...],
    observed_at: str,
    task_id: str,
    attempt_id: str,
) -> dict[str, Any]:
    subject = {
        "discovery_ref": _deterministic_uuid(
            {"subject_kind": subject_kind, "attributes": dict(subject_attributes), "record_kind": record_kind, "record_index": record_index}
        ),
        "subject_kind": subject_kind,
        "attributes": deepcopy(dict(subject_attributes)),
    }
    key_material = {
        "predicate": predicate,
        "subject": subject,
        "value": value,
        "record_kind": record_kind,
        "record_index": record_index,
    }
    return {
        "observation_id": _deterministic_uuid({"observation": key_material, "task_id": task_id, "attempt_id": attempt_id}),
        "observation_key": deterministic_hash_key(key_material, key_type="observation"),
        "predicate": predicate,
        "value": value,
        "status": "OBSERVED",
        "observed_at": observed_at,
        "origin_attempt_id": attempt_id,
        "subject_proposal": subject,
        "provenance": deepcopy(dict(provenance)),
        "evidence_references": list(evidence),
    }


class BuildContextAdapter:
    """Adapt declared build evidence; never reads or executes a build context."""

    supported_predicates = SUPPORTED_PREDICATES

    def adapt(
        self,
        inputs: Mapping[str, Any],
        *,
        requested_predicates: Iterable[str],
        task_id: str,
        attempt_id: str,
        limits: Any,
    ) -> BuildContextAdaptation:
        if not isinstance(inputs, Mapping):
            raise BuildContextValidationError("inputs must be a mapping")
        validate_uuid_v4(task_id, field="task_id")
        validate_uuid_v4(attempt_id, field="attempt_id")
        predicates = tuple(requested_predicates)
        if not predicates or len(predicates) != len(set(predicates)):
            raise BuildContextValidationError("requested_predicates must be non-empty and unique")
        unsupported = sorted(set(predicates) - set(SUPPORTED_PREDICATES))
        if unsupported:
            raise BuildContextValidationError(f"unsupported requested predicates: {unsupported}")
        allowed_input_keys = {
            "dockerfile_records", "dockerfiles", "build_stage_records", "build_stages",
            "build_command_records", "build_commands", "build_result_records", "build_results",
            "dependency_declaration_records", "dependency_declarations", "base_image_lineage_records", "base_image_lineage",
        }
        if set(inputs) - allowed_input_keys:
            raise BuildContextValidationError("inputs contains unsupported top-level fields")

        groups = {
            "dockerfile": _records(inputs, ("dockerfile_records", "dockerfiles"), "dockerfile"),
            "build_stage": _records(inputs, ("build_stage_records", "build_stages"), "build_stage"),
            "build_command": _records(inputs, ("build_command_records", "build_commands"), "build_command"),
            "build_result": _records(inputs, ("build_result_records", "build_results"), "build_result"),
            "dependency_declaration": _records(inputs, ("dependency_declaration_records", "dependency_declarations"), "dependency_declaration"),
            "base_image_lineage": _records(inputs, ("base_image_lineage_records", "base_image_lineage"), "base_image_lineage"),
        }
        total_records = sum(len(value) for value in groups.values())
        candidate_limit = limits.max_candidates - limits.used_candidates
        expansion_limit = limits.max_candidate_expansions - limits.used_candidate_expansions
        if total_records > candidate_limit:
            raise ResourceLimitExceededError("build context records exceed max_candidates")
        if total_records > expansion_limit:
            raise ResourceLimitExceededError("build context records exceed max_candidate_expansions")
        try:
            if len(canonical_bytes(inputs)) > limits.max_snapshot_bytes - limits.used_snapshot_bytes:
                raise ResourceLimitExceededError("build context input exceeds max_snapshot_bytes")
        except (TypeError, ValueError) as exc:
            raise BuildContextValidationError(f"inputs are not canonical JSON: {exc}") from exc

        observations: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        snapshots: list[str] = []

        def add(record_kind: str, index: int, record: Mapping[str, Any], field: str, predicate: str, value: Any, subject_kind: str, attrs: Mapping[str, Any], value_type: str = "string") -> None:
            provenance, evidence, observed_at = _record_context(record, record_kind)
            if predicate not in predicates:
                return
            if value is None:
                warnings.append(_warning(task_id, attempt_id, record_kind, index, field, observed_at))
                return
            if provenance["snapshot_identity_id"] not in snapshots:
                snapshots.append(provenance["snapshot_identity_id"])
            observations.append(_observation(
                predicate=predicate,
                value=_typed(value, value_type=value_type),
                subject_kind=subject_kind,
                subject_attributes=attrs,
                record_kind=record_kind,
                record_index=index,
                provenance=provenance,
                evidence=evidence,
                observed_at=observed_at,
                task_id=task_id,
                attempt_id=attempt_id,
            ))

        for index, record in enumerate(groups["dockerfile"]):
            _check_fields(record, set(_COMMON_FIELDS) | {"path"}, "dockerfile")
            path = _path(record["path"], "dockerfile.path") if record.get("path") is not None else None
            add("dockerfile", index, record, "path", "dockerfile.path", path, "resource", {"resource_type": "file", "path": path or ""})

        for index, record in enumerate(groups["build_stage"]):
            _check_fields(record, set(_COMMON_FIELDS) | {"stage", "name", "index", "from_image", "command"}, "build_stage")
            stage_value = record.get("stage", record.get("name"))
            stage = _string(stage_value, "build_stage.stage") if stage_value is not None else None
            attrs = {"resource_type": "command", "stage": stage or ""}
            if record.get("from_image") is not None:
                attrs["from_image"] = _string(record["from_image"], "build_stage.from_image")
            command = _string(record["command"], "build_stage.command") if record.get("command") is not None else None
            add("build_stage", index, record, "command", "build.command", command, "resource", attrs)

        for index, record in enumerate(groups["build_command"]):
            _check_fields(record, set(_COMMON_FIELDS) | {"stage", "command"}, "build_command")
            stage_value = record.get("stage")
            stage = _string(stage_value, "build_command.stage") if stage_value is not None else None
            command = _string(record["command"], "build_command.command") if record.get("command") is not None else None
            add("build_command", index, record, "command", "build.command", command, "resource", {"resource_type": "command", "stage": stage or ""})

        for index, record in enumerate(groups["build_result"]):
            _check_fields(record, set(_COMMON_FIELDS) | {"stage", "result"}, "build_result")
            stage_value = record.get("stage")
            stage = _string(stage_value, "build_result.stage") if stage_value is not None else None
            result = _string(record["result"], "build_result.result") if record.get("result") is not None else None
            add("build_result", index, record, "result", "build.result", result, "resource", {"resource_type": "command", "stage": stage or ""})

        for index, record in enumerate(groups["dependency_declaration"]):
            _check_fields(record, set(_COMMON_FIELDS) | {"ecosystem", "name", "version", "location"}, "dependency_declaration")
            name = _string(record["name"], "dependency_declaration.name") if record.get("name") is not None else None
            attrs = {"resource_type": "package", "name": name or ""}
            for field, predicate in (("ecosystem", "component.ecosystem"), ("name", "component.name"), ("version", "component.version"), ("location", "component.location")):
                value = record.get(field)
                if field == "location" and value is not None:
                    value = _path(value, "dependency_declaration.location")
                if value is not None:
                    value = _string(value, f"dependency_declaration.{field}")
                add("dependency_declaration", index, record, field, predicate, value, "component", attrs, "version" if field == "version" else "string")
                if field == "location":
                    add("dependency_declaration", index, record, field, "source.path", value, "component", attrs)

        for index, record in enumerate(groups["base_image_lineage"]):
            _check_fields(record, set(_COMMON_FIELDS) | {"stage", "image_reference", "image_digest"}, "base_image_lineage")
            reference = record.get("image_reference")
            if reference is not None:
                reference = _string(reference, "base_image_lineage.image_reference")
            digest = record.get("image_digest")
            if digest is not None:
                digest = _string(digest, "base_image_lineage.image_digest")
                if not _DIGEST_RE.fullmatch(digest):
                    raise BuildContextValidationError("base_image_lineage.image_digest must be sha256:<64 lowercase hex>")
            attrs = {"reference": reference or "", "resource_type": "image"}
            add("base_image_lineage", index, record, "image_reference", "target.image.reference", reference, "target", attrs)
            add("base_image_lineage", index, record, "image_digest", "target.image.digest", digest, "target", attrs, "digest")

        return BuildContextAdaptation(
            observations=tuple(observations),
            warnings=tuple(warnings),
            raw_snapshot_ids=tuple(snapshots),
            counts={kind: len(records) for kind, records in groups.items()},
        )


__all__ = [
    "BUILD_CONTEXT_PROVIDER_ID",
    "BUILD_CONTEXT_PROVIDER_VERSION",
    "BUILD_CONTEXT_SUPPORTED_PREDICATES",
    "BuildContextAdaptation",
    "BuildContextAdapter",
    "BuildContextValidationError",
    "SUPPORTED_PREDICATES",
]
