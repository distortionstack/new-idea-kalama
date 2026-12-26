"""Pure adaptation of explicit, bounded read-only runtime metadata."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any
from uuid import UUID

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4

RUNTIME_OBSERVATION_PROVIDER_ID = "runtime-observation"
RUNTIME_OBSERVATION_PROVIDER_VERSION = "0.1.0"
SUPPORTED_PREDICATES = (
    "runtime.process", "runtime.library", "runtime.endpoint", "runtime.version",
    "container.identifier", "component.name", "component.version", "component.location",
)
RUNTIME_OBSERVATION_SUPPORTED_PREDICATES = SUPPORTED_PREDICATES
_UUID_FIELDS = ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id")
_LOCATOR_KINDS = frozenset({"uri", "file_path", "json_pointer", "json_path", "line_range", "byte_range", "command_output_range", "provider_record"})
_COMMON = frozenset({"provenance", "evidence_reference_ids", "evidence_references", "observed_at", "record_id"})
_IMAGE_FIELDS = frozenset({"image_reference", "image_digest", "image_id", "image_name"})
_CREDENTIAL_RE = re.compile(r"(?:@|token=|password=|secret=|api_key=)", re.I)


class RuntimeObservationValidationError(ValueError):
    """Runtime metadata is malformed or unsafe to interpret."""


@dataclass(frozen=True, slots=True)
class RuntimeObservationAdaptation:
    observations: tuple[Mapping[str, Any], ...]
    warnings: tuple[Mapping[str, Any], ...]
    raw_snapshot_ids: tuple[str, ...]
    counts: Mapping[str, int]


def _uuid(value: Any, field: str) -> str:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise RuntimeObservationValidationError(str(exc)) from exc
    return value


def _string(value: Any, field: str, *, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > 4096 or "\x00" in value:
        raise RuntimeObservationValidationError(f"{field} must be a bounded non-empty string")
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _string(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuntimeObservationValidationError(f"{field} must be RFC 3339") from exc
    if parsed.tzinfo is None:
        raise RuntimeObservationValidationError(f"{field} must include a UTC offset")
    return value


def _path(value: Any, field: str) -> str:
    value = _string(value, field)
    if value.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", value) or "\\" in value or ".." in PurePosixPath(value).parts:
        raise RuntimeObservationValidationError(f"{field} must be a safe relative POSIX path")
    return value


def _locator(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) - {"kind", "value", "start", "end", "fragment"}:
        raise RuntimeObservationValidationError("provenance.locator is malformed")
    kind = value.get("kind")
    if kind not in _LOCATOR_KINDS:
        raise RuntimeObservationValidationError("provenance.locator.kind is unsupported")
    result = {"kind": kind, "value": _string(value.get("value"), "provenance.locator.value")}
    if kind in {"line_range", "byte_range", "command_output_range"}:
        if not isinstance(value.get("start"), int) or not isinstance(value.get("end"), int) or value["start"] < 0 or value["end"] < value["start"]:
            raise RuntimeObservationValidationError("provenance.locator range is invalid")
        result.update(start=value["start"], end=value["end"])
    elif "start" in value or "end" in value:
        raise RuntimeObservationValidationError("provenance.locator range is unsupported")
    if "fragment" in value:
        result["fragment"] = _string(value["fragment"], "provenance.locator.fragment")
    return result


def _context(record: Mapping[str, Any], kind: str) -> tuple[dict[str, Any], tuple[str, ...], str]:
    provenance = record.get("provenance")
    if not isinstance(provenance, Mapping) or set(provenance) != set(_UUID_FIELDS) | {"locator"}:
        raise RuntimeObservationValidationError("record provenance must contain exactly the v1 lineage fields")
    result = {field: _uuid(provenance.get(field), f"provenance.{field}") for field in _UUID_FIELDS}
    result["locator"] = _locator(provenance.get("locator"))
    refs = record.get("evidence_reference_ids", record.get("evidence_references"))
    if not isinstance(refs, (list, tuple)) or not refs:
        raise RuntimeObservationValidationError("record evidence references are required")
    evidence = tuple(_uuid(item, f"evidence_reference_ids[{i}]") for i, item in enumerate(refs))
    if len(evidence) != len(set(evidence)):
        raise RuntimeObservationValidationError("record evidence references must be unique")
    return result, evidence, _timestamp(record.get("observed_at"), f"{kind}.observed_at")


def _records(inputs: Mapping[str, Any], aliases: tuple[str, ...], kind: str) -> tuple[dict[str, Any], ...]:
    present = [key for key in aliases if key in inputs]
    if len(present) > 1:
        raise RuntimeObservationValidationError(f"duplicate {kind} containers")
    if not present:
        return ()
    value = inputs[present[0]]
    if not isinstance(value, (list, tuple)):
        raise RuntimeObservationValidationError(f"{present[0]} must be a bounded list or tuple")
    if len(value) > 10000:
        raise RuntimeObservationValidationError(f"{present[0]} is too large")
    if any(not isinstance(item, Mapping) for item in value):
        raise RuntimeObservationValidationError(f"{present[0]} records must be mappings")
    return tuple(deepcopy(dict(item)) for item in value)


def _id(seed: Any) -> str:
    raw = bytearray(hashlib.sha256(canonical_bytes({"provider": RUNTIME_OBSERVATION_PROVIDER_ID, "seed": seed})).digest()[:16])
    raw[6] = (raw[6] & 15) | 64
    raw[8] = (raw[8] & 63) | 128
    return str(UUID(bytes=bytes(raw)))


def _typed(value: Any, value_type: str = "string") -> dict[str, Any]:
    return {"value_type": value_type, "value": value}


def _observation(predicate: str, value: Any, subject_kind: str, attrs: Mapping[str, Any], kind: str, index: int, provenance: Mapping[str, Any], evidence: tuple[str, ...], observed_at: str, attempt_id: str) -> dict[str, Any]:
    subject = {"discovery_ref": _id({"subject": subject_kind, "attrs": attrs, "kind": kind, "index": index}), "subject_kind": subject_kind, "attributes": deepcopy(dict(attrs))}
    material = {"predicate": predicate, "subject": subject, "value": value, "kind": kind, "index": index}
    return {"observation_id": _id(material), "observation_key": deterministic_hash_key(material, key_type="observation"), "predicate": predicate, "value": value, "status": "OBSERVED", "observed_at": observed_at, "origin_attempt_id": attempt_id, "subject_proposal": subject, "provenance": deepcopy(dict(provenance)), "evidence_references": list(evidence)}


class RuntimeObservationAdapter:
    supported_predicates = SUPPORTED_PREDICATES

    def adapt(self, inputs: Mapping[str, Any], *, requested_predicates: Iterable[str], task_id: str, attempt_id: str, limits: Any) -> RuntimeObservationAdaptation:
        if not isinstance(inputs, Mapping):
            raise RuntimeObservationValidationError("inputs must be a mapping")
        validate_uuid_v4(task_id, field="task_id"); validate_uuid_v4(attempt_id, field="attempt_id")
        predicates = tuple(requested_predicates)
        if not predicates or len(predicates) != len(set(predicates)) or set(predicates) - set(SUPPORTED_PREDICATES):
            raise RuntimeObservationValidationError("requested_predicates are invalid")
        aliases = {
            "process": ("process_records", "runtime_process_records"), "library": ("library_records", "runtime_library_records"),
            "endpoint": ("endpoint_records", "runtime_endpoint_records"), "identity": ("runtime_identity_records", "container_identity_records"),
            "component": ("component_usage_records",), "filesystem": ("filesystem_presence_records",),
        }
        if set(inputs) - {key for names in aliases.values() for key in names}:
            raise RuntimeObservationValidationError("inputs contains unsupported top-level fields")
        groups = {kind: _records(inputs, names, kind) for kind, names in aliases.items()}
        total = sum(map(len, groups.values()))
        if total > limits.max_candidates - limits.used_candidates or total > limits.max_candidate_expansions - limits.used_candidate_expansions:
            raise ResourceLimitExceededError("runtime observation records exceed resource limits")
        try:
            size = len(canonical_bytes(inputs))
        except (TypeError, ValueError) as exc:
            raise RuntimeObservationValidationError(f"inputs are not canonical JSON: {exc}") from exc
        if size > limits.max_snapshot_bytes - limits.used_snapshot_bytes:
            raise ResourceLimitExceededError("runtime observation input exceeds max_snapshot_bytes")
        observations: list[dict[str, Any]] = []; warnings: list[dict[str, Any]] = []; snapshots: list[str] = []
        def add(kind: str, index: int, record: Mapping[str, Any], field: str, predicate: str, value: Any, subject_kind: str, attrs: Mapping[str, Any], value_type: str = "string") -> None:
            if predicate not in predicates: return
            provenance, evidence, observed_at = _context(record, kind)
            if value is None:
                message = f"{kind} record {index} does not establish {field}; value is UNKNOWN"
                warnings.append({"warning_id": _id({"warning": message, "task_id": task_id}), "code": "UNKNOWN_VALUE", "message": message, "occurred_at": observed_at, "task_id": task_id})
                return
            if provenance["snapshot_identity_id"] not in snapshots: snapshots.append(provenance["snapshot_identity_id"])
            observations.append(_observation(predicate, _typed(value, value_type), subject_kind, attrs, kind, index, provenance, evidence, observed_at, attempt_id))
        for i, record in enumerate(groups["process"]):
            allowed = set(_COMMON) | {"name", "pid", "command_line", "executable"}; _check(record, allowed, "process")
            name = _string(record.get("name"), "process.name", required=False)
            add("process", i, record, "name", "runtime.process", name, "resource", {"resource_type": "command", "name": name or ""})
        for i, record in enumerate(groups["library"]):
            _check(record, set(_COMMON) | {"name", "version", "loaded", "path"}, "library")
            loaded = record.get("loaded") is True
            name = _string(record.get("name"), "library.name", required=False) if loaded else None
            add("library", i, record, "loaded library name", "runtime.library", name, "resource", {"resource_type": "file", "name": name or ""})
        for i, record in enumerate(groups["endpoint"]):
            _check(record, set(_COMMON) | {"endpoint", "state", "protocol"}, "endpoint")
            endpoint = _string(record.get("endpoint"), "endpoint.endpoint", required=False)
            if endpoint is not None and _CREDENTIAL_RE.search(endpoint): raise RuntimeObservationValidationError("endpoint must not contain credentials")
            add("endpoint", i, record, "endpoint", "runtime.endpoint", endpoint, "resource", {"resource_type": "endpoint", "endpoint": endpoint or ""})
        for i, record in enumerate(groups["identity"]):
            _check(record, set(_COMMON) | {"container_identifier", "runtime_version", "runtime_name"} | _IMAGE_FIELDS, "runtime identity")
            if set(record) & _IMAGE_FIELDS: raise RuntimeObservationValidationError("runtime identity must not contain image identity fields")
            ident = _string(record.get("container_identifier"), "container_identifier", required=False)
            version = _string(record.get("runtime_version"), "runtime_version", required=False)
            add("identity", i, record, "container_identifier", "container.identifier", ident, "container", {"resource_type": "container", "runtime_name": record.get("runtime_name", "")})
            add("identity", i, record, "runtime_version", "runtime.version", version, "container", {"resource_type": "container", "runtime_name": record.get("runtime_name", "")}, "version")
        for i, record in enumerate(groups["component"]):
            _check(record, set(_COMMON) | {"name", "version", "location", "runtime_used", "source"}, "component usage")
            used = record.get("runtime_used") is True
            name = _string(record.get("name"), "component.name", required=False) if used else None
            version = _string(record.get("version"), "component.version", required=False) if used else None
            location = _path(record.get("location"), "component.location") if used and record.get("location") is not None else None
            attrs = {"resource_type": "package", "name": name or ""}
            add("component", i, record, "name", "component.name", name, "component", attrs)
            add("component", i, record, "version", "component.version", version, "component", attrs, "version")
            add("component", i, record, "location", "component.location", location, "component", attrs)
        for i, record in enumerate(groups["filesystem"]):
            _check(record, set(_COMMON) | {"name", "version", "location", "present"}, "filesystem presence")
            for field, predicate in (("name", "component.name"), ("version", "component.version"), ("location", "component.location")):
                if predicate in predicates:
                    _, _, observed_at = _context(record, "filesystem")
                    message = f"filesystem presence does not establish runtime component usage for {field}"
                    warnings.append({"warning_id": _id({"warning": message, "task_id": task_id, "index": i}), "code": "UNKNOWN_VALUE", "message": message, "occurred_at": observed_at, "task_id": task_id})
        return RuntimeObservationAdaptation(tuple(observations), tuple(warnings), tuple(snapshots), {kind: len(records) for kind, records in groups.items()})


def _check(record: Mapping[str, Any], allowed: set[str], kind: str) -> None:
    if set(record) - allowed: raise RuntimeObservationValidationError(f"{kind} record contains unsupported fields")


__all__ = ["RUNTIME_OBSERVATION_PROVIDER_ID", "RUNTIME_OBSERVATION_PROVIDER_VERSION", "RUNTIME_OBSERVATION_SUPPORTED_PREDICATES", "RuntimeObservationAdaptation", "RuntimeObservationAdapter", "RuntimeObservationValidationError", "SUPPORTED_PREDICATES"]

