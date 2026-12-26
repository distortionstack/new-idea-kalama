"""Bounded, read-only dependency graph evidence provider.

The provider consumes caller-supplied declaration, resolution, installation
origin, component, and edge records.  It never resolves coordinates, follows
edges, reads artifacts, contacts a registry, or allocates identities.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from typing import Any
from uuid import UUID

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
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


DEPENDENCY_GRAPH_PROVIDER_ID = "dependency-graph"
DEPENDENCY_GRAPH_PROVIDER_VERSION = "0.1.0"
DEPENDENCY_GRAPH_SUPPORTED_PREDICATES = (
    "dependency.name",
    "dependency.version",
    "dependency.constraint",
    "dependency.graph",
    "component.name",
    "component.version",
    "component.location",
    "component.ecosystem",
)

_PREDICATE_FIELDS = {
    "component.name": "name",
    "component.version": "version",
    "component.location": "location",
    "component.ecosystem": "ecosystem",
}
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
_PROVENANCE_FIELDS = frozenset(
    {
        "source_identity_id",
        "acquisition_event_id",
        "snapshot_identity_id",
        "content_identity_id",
        "locator",
    }
)
_RECORD_ALIASES = {
    "declarations": ("declarations", "declaration_records", "dependency_declarations"),
    "resolutions": ("resolutions", "resolution_records", "resolved_dependencies"),
    "installation_origins": (
        "installation_origins",
        "installation_origin_records",
        "origins",
    ),
    "edges": ("edges", "dependency_edges"),
    "components": ("components", "component_records"),
}


class DependencyGraphInputError(ValueError):
    """Supplied dependency graph evidence is not safely mappable."""


def _deterministic_uuid(seed_type: str, value: Any) -> str:
    digest = bytearray(
        hashlib.sha256(canonical_bytes({"seed_type": seed_type, "value": value})).digest()[:16]
    )
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _non_empty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DependencyGraphInputError(f"{field} must be a non-empty string")
    return value


def _uuid(value: Any, field: str) -> str:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise DependencyGraphInputError(str(exc)) from exc
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _non_empty_string(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DependencyGraphInputError(f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise DependencyGraphInputError(f"{field} must include an explicit UTC offset")
    return value


def _locator(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise DependencyGraphInputError(f"{field} must be a mapping")
    allowed = {"kind", "value", "start", "end", "fragment"}
    if set(value) - allowed:
        raise DependencyGraphInputError(f"{field} contains unsupported fields")
    kind = value.get("kind")
    if kind not in _LOCATOR_KINDS:
        raise DependencyGraphInputError(f"{field}.kind is unsupported")
    result = {"kind": kind, "value": _non_empty_string(value.get("value"), f"{field}.value")}
    if kind in {"line_range", "byte_range", "command_output_range"}:
        for name in ("start", "end"):
            if not isinstance(value.get(name), int) or value[name] < 0:
                raise DependencyGraphInputError(f"{field}.{name} must be a non-negative integer")
            result[name] = value[name]
    elif "start" in value or "end" in value:
        raise DependencyGraphInputError(f"{field} ranges are unsupported for this locator kind")
    if "fragment" in value:
        if not isinstance(value["fragment"], str):
            raise DependencyGraphInputError(f"{field}.fragment must be a string")
        result["fragment"] = value["fragment"]
    return result


def _provenance(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise DependencyGraphInputError(f"{field} must be a mapping")
    if set(value) - _PROVENANCE_FIELDS:
        raise DependencyGraphInputError(f"{field} contains unsupported fields")
    missing = sorted(_PROVENANCE_FIELDS - set(value))
    if missing:
        raise DependencyGraphInputError(f"{field} is missing {missing[0]}")
    result = {
        name: _uuid(value[name], f"{field}.{name}")
        for name in _PROVENANCE_FIELDS - {"locator"}
    }
    result["locator"] = _locator(value["locator"], f"{field}.locator")
    return result


def _evidence_references(value: Any, field: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise DependencyGraphInputError(f"{field} must be a non-empty sequence")
    result = tuple(_uuid(item, f"{field}[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise DependencyGraphInputError(f"{field} must not contain duplicates")
    return result


def _bounded_records(value: Any, field: str) -> tuple[Mapping[str, Any], ...]:
    if value is None:
        return ()
    if isinstance(value, Mapping):
        value = (value,)
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise DependencyGraphInputError(f"{field} must be a bounded list or tuple")
    records = tuple(value)
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise DependencyGraphInputError(f"{field}[{index}] must be a mapping")
    return records


def _bounded_values(value: Any, field: str) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise DependencyGraphInputError(f"{field} must be a bounded list or tuple")
    return tuple(value)


def _first(record: Mapping[str, Any], names: tuple[str, ...]) -> Any:
    for name in names:
        if name in record:
            return record[name]
    return None


def _ref(record: Mapping[str, Any], names: tuple[str, ...], field: str) -> str:
    value = _first(record, names)
    if value is None:
        raise DependencyGraphInputError(f"{field} is required")
    if isinstance(value, Mapping):
        value = value.get("subject_id", value.get("identity_id", value.get("dependency_id")))
    return _uuid(value, field)


def _optional_string(record: Mapping[str, Any], names: tuple[str, ...], field: str) -> str | None:
    value = _first(record, names)
    if value is None:
        return None
    return _non_empty_string(value, field)


def _source_metadata(record: Mapping[str, Any], names: tuple[str, ...], field: str) -> Any:
    value = _first(record, names)
    if value is None:
        return None
    if isinstance(value, Mapping):
        return deepcopy(dict(value))
    if isinstance(value, str):
        return {"value": _non_empty_string(value, field)}
    raise DependencyGraphInputError(f"{field} must be a mapping or non-empty string")


def _record_provenance(
    record: Mapping[str, Any],
    defaults: Mapping[str, Any],
    *,
    source_names: tuple[str, ...],
    field: str,
) -> tuple[dict[str, Any], tuple[str, ...], str]:
    source = _first(record, source_names)
    source = source if isinstance(source, Mapping) else {}
    provenance_value = source.get("provenance", source.get("source_provenance"))
    if provenance_value is None:
        provenance_value = record.get("provenance", record.get("source_provenance", defaults.get("provenance")))
    evidence_value = source.get("evidence_reference_ids", source.get("evidence_references"))
    if evidence_value is None:
        evidence_value = record.get(
            "evidence_reference_ids",
            record.get("evidence_references", defaults.get("evidence_reference_ids")),
        )
    observed_at = source.get("observed_at", record.get("observed_at", defaults.get("observed_at")))
    provenance = _provenance(provenance_value, f"{field}.provenance")
    references = _evidence_references(evidence_value, f"{field}.evidence_reference_ids")
    observed = _timestamp(observed_at, f"{field}.observed_at")
    return provenance, references, observed


def _append_unique(target: list[Mapping[str, Any]], records: tuple[Mapping[str, Any], ...]) -> None:
    seen = {canonical_bytes(item) for item in target}
    for record in records:
        marker = canonical_bytes(record)
        if marker not in seen:
            target.append(record)
            seen.add(marker)


def _nested_records(inputs: Mapping[str, Any]) -> dict[str, list[Mapping[str, Any]]]:
    result = {name: [] for name in _RECORD_ALIASES}
    nested_value = inputs.get("dependency_records", inputs.get("graph_records"))
    for index, parent in enumerate(_bounded_records(nested_value, "inputs.dependency_records")):
        dependency_ref = parent.get("dependency_ref", parent.get("dependency_id"))
        for kind, names in (
            ("declarations", ("declaration", "declared")),
            ("resolutions", ("resolution", "resolved")),
            ("installation_origins", ("installation_origin", "origin")),
        ):
            value = _first(parent, names)
            if value is None:
                continue
            records = _bounded_records(value, f"inputs.dependency_records[{index}].{kind}")
            for record in records:
                item = deepcopy(dict(record))
                if dependency_ref is not None and "dependency_ref" not in item and "dependency_id" not in item:
                    item["dependency_ref"] = dependency_ref
                result[kind].append(item)
        edge_value = parent.get("edges", parent.get("edge"))
        if edge_value is not None:
            for edge in _bounded_records(edge_value, f"inputs.dependency_records[{index}].edges"):
                item = deepcopy(dict(edge))
                result["edges"].append(item)
        component_value = parent.get("component")
        if component_value is not None:
            for component in _bounded_records(component_value, f"inputs.dependency_records[{index}].component"):
                result["components"].append(deepcopy(dict(component)))
    return result


def _input_records(inputs: Mapping[str, Any]) -> dict[str, tuple[Mapping[str, Any], ...]]:
    nested = _nested_records(inputs)
    result: dict[str, tuple[Mapping[str, Any], ...]] = {}
    for kind, aliases in _RECORD_ALIASES.items():
        records: list[Mapping[str, Any]] = []
        for alias in aliases:
            if alias in inputs:
                _append_unique(records, _bounded_records(inputs[alias], f"inputs.{alias}"))
        _append_unique(records, tuple(nested[kind]))
        result[kind] = tuple(records)
    return result


def _normalize_declaration(record: Mapping[str, Any], index: int, defaults: Mapping[str, Any]) -> dict[str, Any]:
    provenance, references, observed_at = _record_provenance(
        record,
        defaults,
        source_names=("declaration_source", "source"),
        field=f"declarations[{index}]",
    )
    value: dict[str, Any] = {
        "dependency_ref": _ref(record, ("dependency_ref", "dependency_id", "subject_ref"), f"declarations[{index}].dependency_ref"),
        "provenance": provenance,
        "evidence_reference_ids": list(references),
        "observed_at": observed_at,
    }
    name = _optional_string(record, ("name", "dependency_name", "declared_name"), f"declarations[{index}].name")
    constraint = _optional_string(
        record,
        ("constraint", "version_constraint", "declared_constraint"),
        f"declarations[{index}].constraint",
    )
    if name is not None:
        value["name"] = name
    if constraint is not None:
        value["constraint"] = constraint
    source = _source_metadata(record, ("declaration_source", "source"), f"declarations[{index}].source")
    if source is not None:
        value["declaration_source"] = source
    return value


def _normalize_resolution(record: Mapping[str, Any], index: int, defaults: Mapping[str, Any]) -> dict[str, Any]:
    provenance, references, observed_at = _record_provenance(
        record,
        defaults,
        source_names=("resolution_source", "source"),
        field=f"resolutions[{index}]",
    )
    value: dict[str, Any] = {
        "dependency_ref": _ref(record, ("dependency_ref", "dependency_id", "subject_ref"), f"resolutions[{index}].dependency_ref"),
        "provenance": provenance,
        "evidence_reference_ids": list(references),
        "observed_at": observed_at,
    }
    version = _optional_string(record, ("version", "resolved_version", "dependency_version"), f"resolutions[{index}].version")
    name = _optional_string(record, ("name", "dependency_name", "resolved_name"), f"resolutions[{index}].name")
    if version is not None:
        value["version"] = version
    if name is not None:
        value["name"] = name
    source = _source_metadata(record, ("resolution_source", "source"), f"resolutions[{index}].source")
    if source is not None:
        value["resolution_source"] = source
    return value


def _normalize_origin(record: Mapping[str, Any], index: int, defaults: Mapping[str, Any]) -> dict[str, Any]:
    provenance, references, observed_at = _record_provenance(
        record,
        defaults,
        source_names=("installation_source", "origin_source", "source"),
        field=f"installation_origins[{index}]",
    )
    value: dict[str, Any] = {
        "dependency_ref": _ref(record, ("dependency_ref", "dependency_id", "subject_ref"), f"installation_origins[{index}].dependency_ref"),
        "provenance": provenance,
        "evidence_reference_ids": list(references),
        "observed_at": observed_at,
    }
    origin = _first(record, ("installation_origin", "origin", "origin_ref"))
    if origin is not None:
        if isinstance(origin, Mapping):
            value["installation_origin"] = deepcopy(dict(origin))
        else:
            value["installation_origin"] = {"value": _non_empty_string(origin, f"installation_origins[{index}].origin")}
    source = _source_metadata(
        record,
        ("installation_source", "origin_source", "source"),
        f"installation_origins[{index}].source",
    )
    if source is not None:
        value["installation_source"] = source
    return value


def _normalize_component(record: Mapping[str, Any], index: int, defaults: Mapping[str, Any]) -> dict[str, Any]:
    provenance, references, observed_at = _record_provenance(
        record,
        defaults,
        source_names=("component_source", "source"),
        field=f"components[{index}]",
    )
    value: dict[str, Any] = {
        "component_ref": _ref(record, ("component_ref", "component_id", "subject_ref"), f"components[{index}].component_ref"),
        "provenance": provenance,
        "evidence_reference_ids": list(references),
        "observed_at": observed_at,
    }
    for field in ("name", "version", "location", "ecosystem"):
        field_value = _optional_string(record, (field, f"component_{field}"), f"components[{index}].{field}")
        if field_value is not None:
            value[field] = field_value
    source = _source_metadata(record, ("component_source", "source"), f"components[{index}].source")
    if source is not None:
        value["component_source"] = source
    return value


def _normalize_edge(record: Mapping[str, Any], index: int, defaults: Mapping[str, Any]) -> dict[str, Any]:
    provenance, references, observed_at = _record_provenance(
        record,
        defaults,
        source_names=("edge_source", "declaration_source", "source"),
        field=f"edges[{index}]",
    )
    relationship = record.get("relationship")
    if relationship not in {"direct", "transitive"}:
        raise DependencyGraphInputError(f"edges[{index}].relationship must be direct or transitive")
    value: dict[str, Any] = {
        "from_ref": _ref(record, ("from_ref", "source_ref"), f"edges[{index}].from_ref"),
        "to_ref": _ref(record, ("to_ref", "target_ref"), f"edges[{index}].to_ref"),
        "relationship": relationship,
        "provenance": provenance,
        "evidence_reference_ids": list(references),
        "observed_at": observed_at,
    }
    for field in (
        "declared_dependency_ref",
        "resolved_dependency_ref",
    ):
        if field in record:
            value[field] = _uuid(record[field], f"edges[{index}].{field}")
    for field in (
        "declaration_source",
        "resolution_source",
        "installation_origin",
        "declared",
        "resolved",
        "metadata",
    ):
        if field in record:
            if not isinstance(record[field], Mapping):
                raise DependencyGraphInputError(f"edges[{index}].{field} must be a mapping")
            value[field] = deepcopy(dict(record[field]))
    source = _source_metadata(record, ("edge_source", "declaration_source", "source"), f"edges[{index}].source")
    if source is not None:
        value["edge_source"] = source
    return value


def _warning(*, code: str, message: str, task_id: str, attempt_id: str, record: Mapping[str, Any]) -> dict[str, Any]:
    occurred_at = record.get("observed_at", "1970-01-01T00:00:00Z")
    warning_id = _deterministic_uuid(
        "dependency-graph-warning",
        {"code": code, "message": message, "task_id": task_id, "attempt_id": attempt_id, "record": record},
    )
    return {
        "warning_id": warning_id,
        "code": code,
        "message": message,
        "occurred_at": occurred_at,
    }


def _observation(
    *,
    predicate: str,
    value: Mapping[str, Any],
    subject_ref: str,
    observed_at: str,
    attempt_id: str,
    provenance: Mapping[str, Any],
    evidence_references: list[str],
    source_kind: str,
) -> dict[str, Any]:
    observation_value = deepcopy(dict(value))
    observation_id = _deterministic_uuid(
        "dependency-graph-observation",
        {
            "attempt_id": attempt_id,
            "predicate": predicate,
            "subject_ref": subject_ref,
            "value": observation_value,
            "provenance": provenance,
            "source_kind": source_kind,
        },
    )
    return {
        "observation_id": observation_id,
        "observation_key": deterministic_hash_key(
            {"predicate": predicate, "subject": subject_ref}, key_type="observation"
        ),
        "predicate": predicate,
        "value": observation_value,
        "status": "OBSERVED",
        "observed_at": observed_at,
        "origin_attempt_id": attempt_id,
        "subject_ref": subject_ref,
        "provenance": deepcopy(dict(provenance)),
        "evidence_references": list(evidence_references),
        "notes": f"source_kind={source_kind}",
    }


def _validate_requested(predicates: Any) -> tuple[str, ...]:
    if isinstance(predicates, (str, bytes)) or not isinstance(predicates, (list, tuple)):
        raise DependencyGraphInputError("requested_predicates must be a bounded list or tuple")
    result = tuple(predicates)
    if not result or any(not isinstance(item, str) or not item for item in result):
        raise DependencyGraphInputError("requested_predicates must contain non-empty predicates")
    if len(result) != len(set(result)):
        raise DependencyGraphInputError("requested_predicates must not contain duplicates")
    unsupported = sorted(set(result) - set(DEPENDENCY_GRAPH_SUPPORTED_PREDICATES))
    if unsupported:
        raise DependencyGraphInputError(f"unsupported predicates: {unsupported}")
    return result


def _consume_bounded(context: Any, package: ProviderWorkPackage, resource: str, amount: int) -> None:
    maximum = getattr(package.limits, f"max_{resource}")
    used = getattr(package.limits, f"used_{resource}")
    if used + amount > maximum:
        raise ResourceLimitExceededError(f"{resource} limit exceeded")
    context.consume(resource, amount)


def collect_dependency_graph(context: Any, work_package: ProviderWorkPackage) -> ProviderResult:
    """Collect explicit dependency graph records without resolving dependencies."""

    if not isinstance(work_package, ProviderWorkPackage):
        raise TypeError("work_package must be ProviderWorkPackage")
    inputs = work_package.inputs
    if not isinstance(inputs, Mapping):
        raise DependencyGraphInputError("work package inputs must be a mapping")
    requested = _validate_requested(work_package.requested_predicates)
    records = _input_records(inputs)
    raw_count = sum(len(value) for value in records.values())
    _consume_bounded(context, work_package, "candidate_expansions", raw_count)

    usage = inputs.get("resource_usage", {})
    if usage is None:
        usage = {}
    if not isinstance(usage, Mapping):
        raise DependencyGraphInputError("resource_usage must be a mapping")
    for name in ("network_requests", "download_bytes"):
        amount = usage.get(name, 0)
        if not isinstance(amount, int) or amount < 0:
            raise DependencyGraphInputError(f"resource_usage.{name} must be a non-negative integer")
        if amount:
            raise DependencyGraphInputError("dependency graph provider does not perform network or artifact operations")

    defaults = {
        "provenance": inputs.get("provenance", inputs.get("source_provenance")),
        "evidence_reference_ids": inputs.get(
            "evidence_reference_ids", inputs.get("evidence_references")
        ),
        "observed_at": inputs.get("observed_at"),
    }
    normalized = {
        "declarations": tuple(_normalize_declaration(item, index, defaults) for index, item in enumerate(records["declarations"])),
        "resolutions": tuple(_normalize_resolution(item, index, defaults) for index, item in enumerate(records["resolutions"])),
        "installation_origins": tuple(_normalize_origin(item, index, defaults) for index, item in enumerate(records["installation_origins"])),
        "components": tuple(_normalize_component(item, index, defaults) for index, item in enumerate(records["components"])),
        "edges": tuple(_normalize_edge(item, index, defaults) for index, item in enumerate(records["edges"])),
    }
    refs = {
        item.get("dependency_ref")
        for kind in ("declarations", "resolutions", "installation_origins")
        for item in normalized[kind]
    }
    refs.update(item.get("component_ref") for item in normalized["components"])
    refs.update(item.get("from_ref") for item in normalized["edges"])
    refs.update(item.get("to_ref") for item in normalized["edges"])
    _consume_bounded(context, work_package, "candidates", len(refs))

    observations: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    declarations_by_ref = {item["dependency_ref"]: item for item in normalized["declarations"]}

    for index, record in enumerate(normalized["declarations"]):
        subject_ref = record["dependency_ref"]
        if "name" in record and "dependency.name" in requested:
            observations.append(
                _observation(
                    predicate="dependency.name",
                    value={"value_type": "string", "value": record["name"]},
                    subject_ref=subject_ref,
                    observed_at=record["observed_at"],
                    attempt_id=work_package.attempt_id,
                    provenance=record["provenance"],
                    evidence_references=record["evidence_reference_ids"],
                    source_kind="declaration",
                )
            )
        elif "dependency.name" in requested:
            warnings.append(
                _warning(
                    code="UNKNOWN_VALUE",
                    message="declared dependency name is unavailable",
                    task_id=work_package.task_id,
                    attempt_id=work_package.attempt_id,
                    record=record,
                )
            )
        if "constraint" in record and "dependency.constraint" in requested:
            observations.append(
                _observation(
                    predicate="dependency.constraint",
                    value={"value_type": "string", "value": record["constraint"]},
                    subject_ref=subject_ref,
                    observed_at=record["observed_at"],
                    attempt_id=work_package.attempt_id,
                    provenance=record["provenance"],
                    evidence_references=record["evidence_reference_ids"],
                    source_kind="declaration",
                )
            )
        elif "dependency.constraint" in requested:
            warnings.append(
                _warning(
                    code="UNKNOWN_VALUE",
                    message="declared dependency constraint is unavailable",
                    task_id=work_package.task_id,
                    attempt_id=work_package.attempt_id,
                    record=record,
                )
            )

    for record in normalized["resolutions"]:
        if "version" in record and "dependency.version" in requested:
            observations.append(
                _observation(
                    predicate="dependency.version",
                    value={"value_type": "version", "value": record["version"]},
                    subject_ref=record["dependency_ref"],
                    observed_at=record["observed_at"],
                    attempt_id=work_package.attempt_id,
                    provenance=record["provenance"],
                    evidence_references=record["evidence_reference_ids"],
                    source_kind="resolution",
                )
            )
        elif "dependency.version" in requested:
            warnings.append(
                _warning(
                    code="UNKNOWN_VALUE",
                    message="resolved dependency version is unavailable",
                    task_id=work_package.task_id,
                    attempt_id=work_package.attempt_id,
                    record=record,
                )
            )

    if "dependency.version" in requested:
        resolved_refs = {record["dependency_ref"] for record in normalized["resolutions"]}
        for record in normalized["declarations"]:
            if record["dependency_ref"] not in resolved_refs:
                warnings.append(
                    _warning(
                        code="UNKNOWN_VALUE",
                        message="resolved dependency version is unavailable",
                        task_id=work_package.task_id,
                        attempt_id=work_package.attempt_id,
                        record=record,
                    )
                )

    for record in normalized["components"]:
        for predicate, field in _PREDICATE_FIELDS.items():
            if predicate not in requested:
                continue
            if field not in record:
                warnings.append(
                    _warning(
                        code="UNKNOWN_VALUE",
                        message=f"component {field} is unavailable",
                        task_id=work_package.task_id,
                        attempt_id=work_package.attempt_id,
                        record=record,
                    )
                )
                continue
            value_type = "version" if field == "version" else "string"
            observations.append(
                _observation(
                    predicate=predicate,
                    value={"value_type": value_type, "value": record[field]},
                    subject_ref=record["component_ref"],
                    observed_at=record["observed_at"],
                    attempt_id=work_package.attempt_id,
                    provenance=record["provenance"],
                    evidence_references=record["evidence_reference_ids"],
                    source_kind="component",
                )
            )

    for record in normalized["edges"]:
        if "dependency.graph" not in requested:
            continue
        graph_value: dict[str, Any] = {
            "from_ref": record["from_ref"],
            "to_ref": record["to_ref"],
            "relationship": record["relationship"],
        }
        for field in (
            "declared_dependency_ref",
            "resolved_dependency_ref",
            "declaration_source",
            "resolution_source",
            "installation_origin",
            "declared",
            "resolved",
            "metadata",
            "edge_source",
        ):
            if field in record:
                graph_value[field] = deepcopy(record[field])
        observations.append(
            _observation(
                predicate="dependency.graph",
                value={"value_type": "object", "value": graph_value},
                subject_ref=record["from_ref"],
                observed_at=record["observed_at"],
                attempt_id=work_package.attempt_id,
                provenance=record["provenance"],
                evidence_references=record["evidence_reference_ids"],
                source_kind="edge",
            )
        )

    for record in normalized["installation_origins"]:
        if "installation_origin" not in record:
            warnings.append(
                _warning(
                    code="UNKNOWN_VALUE",
                    message="installation origin is unavailable",
                    task_id=work_package.task_id,
                    attempt_id=work_package.attempt_id,
                    record=record,
                )
            )

    observations.sort(key=lambda item: (item["predicate"], item["subject_ref"], item["observation_id"]))
    warnings.sort(key=lambda item: item["warning_id"])
    raw_snapshot_ids = {
        record["provenance"]["snapshot_identity_id"]
        for kind in normalized.values()
        for record in kind
    }
    for index, snapshot_id in enumerate(_bounded_values(inputs.get("raw_snapshot_ids", ()), "raw_snapshot_ids")):
        raw_snapshot_ids.add(_uuid(snapshot_id, f"raw_snapshot_ids[{index}]"))

    status = "FAILED" if not observations else ("PARTIAL" if warnings else "COLLECTED")
    metadata = {
        "ecosystem": inputs.get("ecosystem", "maven"),
        "declarations": deepcopy(list(normalized["declarations"])),
        "resolutions": deepcopy(list(normalized["resolutions"])),
        "installation_origins": deepcopy(list(normalized["installation_origins"])),
        "components": deepcopy(list(normalized["components"])),
        "edges": deepcopy(list(normalized["edges"])),
        "declared_dependency_refs": sorted(declarations_by_ref),
        "resolved_dependency_refs": sorted({item["dependency_ref"] for item in normalized["resolutions"]}),
        "installation_origin_dependency_refs": sorted({item["dependency_ref"] for item in normalized["installation_origins"]}),
    }
    result_seed = {
        "task_id": work_package.task_id,
        "attempt_id": work_package.attempt_id,
        "provider": DEPENDENCY_GRAPH_PROVIDER_ID,
        "status": status,
        "observations": observations,
        "warnings": warnings,
        "metadata": metadata,
    }
    return ProviderResult(
        provider_result_id=_deterministic_uuid("dependency-graph-provider-result", result_seed),
        task_id=work_package.task_id,
        attempt_id=work_package.attempt_id,
        provider_name=DEPENDENCY_GRAPH_PROVIDER_ID,
        provider_version=DEPENDENCY_GRAPH_PROVIDER_VERSION,
        status=status,
        output=ObservationBatch(tuple(observations)),
        raw_snapshot_ids=tuple(sorted(raw_snapshot_ids)),
        warnings=tuple(warnings),
        collection_metadata=metadata,
    )


class DependencyGraphAdapter:
    """Read-only adapter for explicit dependency graph records."""

    supported_predicates = DEPENDENCY_GRAPH_SUPPORTED_PREDICATES

    def collect(self, context: Any, work_package: ProviderWorkPackage) -> ProviderResult:
        return collect_dependency_graph(context, work_package)


class DependencyGraphProvider(DependencyGraphAdapter):
    """Named provider implementation for the static provider registry."""


def dependency_graph_spec() -> ProviderSpec:
    return ProviderSpec(
        provider_id=DEPENDENCY_GRAPH_PROVIDER_ID,
        provider_version=DEPENDENCY_GRAPH_PROVIDER_VERSION,
        provider_kind="package_manager",
        provider=DependencyGraphProvider(),
        supported_predicates=DEPENDENCY_GRAPH_SUPPORTED_PREDICATES,
        allowed_operations=frozenset(),
        timeout_seconds=1,
    )


DEPENDENCY_GRAPH_PROVIDER = dependency_graph_spec()
DEPENDENCY_GRAPH_SPEC = DEPENDENCY_GRAPH_PROVIDER
PROVIDER_SPEC = DEPENDENCY_GRAPH_PROVIDER
provider_spec = dependency_graph_spec
dependency_graph_provider = DEPENDENCY_GRAPH_PROVIDER.provider


__all__ = [
    "DEPENDENCY_GRAPH_PROVIDER",
    "DEPENDENCY_GRAPH_PROVIDER_ID",
    "DEPENDENCY_GRAPH_PROVIDER_VERSION",
    "DEPENDENCY_GRAPH_SPEC",
    "DEPENDENCY_GRAPH_SUPPORTED_PREDICATES",
    "DependencyGraphAdapter",
    "DependencyGraphInputError",
    "DependencyGraphProvider",
    "PROVIDER_SPEC",
    "collect_dependency_graph",
    "dependency_graph_provider",
    "dependency_graph_spec",
    "provider_spec",
]

