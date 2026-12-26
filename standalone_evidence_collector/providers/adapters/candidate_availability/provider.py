"""Read-only, fixture-backed candidate availability provider.

The adapter accepts package context and availability records that have already
been supplied by the caller.  It never resolves a package, performs I/O, or
creates/merges identity records.  The input shape is intentionally small:

.. code-block:: python

    {
        "package_context": {
            "candidate_ref": {"candidate_id": ..., "candidate_key": ...},
            "resource_ref": {"resource_id": ..., "resource_key": ...},
            "provenance": {
                "source_identity_id": ..., "acquisition_event_id": ...,
                "snapshot_identity_id": ..., "content_identity_id": ...,
                "evidence_reference_ids": [...], "locator": {...},
            },
            "observed_at": "2026-12-06T00:00:01Z",
        },
        "availability": [
            {
                "available_version": "3.1.5",
                "repository": "https://repo.example.invalid/main",
                "version_available": True,
                "package_available": True,
            }
        ],
        "resource_usage": {"network_requests": 0, "download_bytes": 0},
    }

Each availability record may override the package context references and
provenance, but an observation is never emitted without explicit candidate and
resource references.  The caller remains responsible for identity binding.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import datetime
from typing import Any, Mapping

from standalone_evidence_collector.providers.context import ProviderContext, ResourceLimitExceededError
from standalone_evidence_collector.providers.models import (
    ObservationBatch,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
)
from standalone_evidence_collector.providers.normalization import ProviderOutputError
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation.identifiers import (
    deterministic_hash_key,
    validate_uuid_v4,
)


CANDIDATE_AVAILABILITY_PROVIDER_ID = "candidate-availability"
CANDIDATE_AVAILABILITY_PROVIDER_VERSION = "0.1.0"
AVAILABLE_VERSION_PREDICATE = "package.available_version"
REPOSITORY_PREDICATE = "package.repository"
VERSION_AVAILABLE_PREDICATE = "repository.version_available"
PACKAGE_AVAILABLE_PREDICATE = "repository.package_available"
SUPPORTED_PREDICATES = (
    AVAILABLE_VERSION_PREDICATE,
    REPOSITORY_PREDICATE,
    VERSION_AVAILABLE_PREDICATE,
    PACKAGE_AVAILABLE_PREDICATE,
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

# These are read-only views already supplied by G2.  No network, download,
# storage-write, or identity-write capability is declared here.
ALLOWED_OPERATIONS = frozenset(
    {
        "identity.candidate",
        "identity.resource",
    }
)


class CandidateAvailabilityInputError(ProviderOutputError):
    """The supplied package context or availability record is invalid."""


def _deterministic_uuid(value: Any) -> str:
    """Return a stable UUID-shaped v4 value without using random state."""

    digest = bytearray(hashlib.sha256(canonical_bytes(value)).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    raw = digest.hex()
    return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"


def _non_empty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CandidateAvailabilityInputError(f"{field} must be a non-empty string")
    return value


def _typed_key(value: Any, key_type: str, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise CandidateAvailabilityInputError(f"{field} must be a deterministic identity key")
    try:
        canonical_form = value["canonical_form"]
        parsed = json.loads(canonical_form)
    except (KeyError, TypeError, ValueError) as exc:
        raise CandidateAvailabilityInputError(f"{field} is malformed") from exc
    expected = deterministic_hash_key(parsed, key_type=key_type)
    if dict(value) != expected:
        raise CandidateAvailabilityInputError(f"{field} does not match its canonical identity material")
    return deepcopy(dict(expected))


def _identity_ref(value: Any, identity_kind: str, field: str) -> dict[str, Any]:
    if isinstance(value, str):
        validate_uuid_v4(value, field=f"{field}.{identity_kind}_id")
        return {f"{identity_kind}_id": value}
    if not isinstance(value, Mapping):
        raise CandidateAvailabilityInputError(f"{field} must be an explicit {identity_kind} reference")
    identity_id = value.get(f"{identity_kind}_id")
    validate_uuid_v4(identity_id, field=f"{field}.{identity_kind}_id")
    key = _typed_key(value.get(f"{identity_kind}_key"), identity_kind, f"{field}.{identity_kind}_key")
    return {f"{identity_kind}_id": identity_id, f"{identity_kind}_key": key}


def _references(value: Mapping[str, Any], *, field: str) -> tuple[dict[str, Any], dict[str, Any]]:
    return (
        _identity_ref(value.get("candidate_ref"), "candidate", f"{field}.candidate_ref"),
        _identity_ref(value.get("resource_ref"), "resource", f"{field}.resource_ref"),
    )


def _provenance(
    value: Any,
    *,
    field: str,
    evidence_ids: Any = None,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    if not isinstance(value, Mapping):
        raise CandidateAvailabilityInputError(f"{field} must be a provenance mapping")
    required = (
        "source_identity_id",
        "acquisition_event_id",
        "snapshot_identity_id",
        "content_identity_id",
        "locator",
    )
    result: dict[str, Any] = {}
    for name in required:
        if name not in value:
            raise CandidateAvailabilityInputError(f"{field}.{name} is required")
        if name.endswith("_id"):
            validate_uuid_v4(value[name], field=f"{field}.{name}")
            result[name] = value[name]
        else:
            locator = value[name]
            if not isinstance(locator, Mapping):
                raise CandidateAvailabilityInputError(f"{field}.locator must be a mapping")
            if set(locator) - {"kind", "value", "start", "end", "fragment"}:
                raise CandidateAvailabilityInputError(f"{field}.locator contains unsupported fields")
            if locator.get("kind") not in _LOCATOR_KINDS:
                raise CandidateAvailabilityInputError(f"{field}.locator.kind is unsupported")
            _non_empty_string(locator.get("value"), f"{field}.locator.value")
            if locator["kind"] in {"line_range", "byte_range", "command_output_range"}:
                for range_name in ("start", "end"):
                    if not isinstance(locator.get(range_name), int) or locator[range_name] < 0:
                        raise CandidateAvailabilityInputError(
                            f"{field}.locator.{range_name} must be a non-negative integer"
                        )
            elif "start" in locator or "end" in locator:
                raise CandidateAvailabilityInputError(f"{field}.locator ranges are unsupported")
            if "fragment" in locator and not isinstance(locator["fragment"], str):
                raise CandidateAvailabilityInputError(f"{field}.locator.fragment must be a string")
            result[name] = deepcopy(dict(locator))

    if evidence_ids is None:
        evidence_ids = value.get("evidence_reference_ids")
    if not isinstance(evidence_ids, (list, tuple)) or not evidence_ids:
        raise CandidateAvailabilityInputError(f"{field}.evidence_reference_ids must be non-empty")
    normalized_ids: list[str] = []
    for index, evidence_id in enumerate(evidence_ids):
        validate_uuid_v4(evidence_id, field=f"{field}.evidence_reference_ids[{index}]")
        normalized_ids.append(evidence_id)
    if len(normalized_ids) != len(set(normalized_ids)):
        raise CandidateAvailabilityInputError(f"{field}.evidence_reference_ids must not contain duplicates")
    return result, tuple(normalized_ids)


def _observed_at(value: Mapping[str, Any], *, field: str) -> str:
    # The value is supplied evidence metadata.  A fixed fallback keeps a
    # fixture-only provider deterministic when callers omit an optional time.
    observed_at = value.get("observed_at", "1970-01-01T00:00:00Z")
    if not isinstance(observed_at, str) or not observed_at:
        raise CandidateAvailabilityInputError(f"{field}.observed_at must be a non-empty timestamp")
    try:
        parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CandidateAvailabilityInputError(f"{field}.observed_at must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise CandidateAvailabilityInputError(f"{field}.observed_at must include an explicit UTC offset")
    return observed_at


def _availability_string(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise CandidateAvailabilityInputError(f"{field} must be a boolean")
    return value


def _record_value(record: Mapping[str, Any], field: str) -> Any:
    if field not in record or record[field] is None:
        return None
    value = record[field]
    if field == "available_version":
        return _non_empty_string(value, field)
    if field == "repository":
        return _non_empty_string(value, field)
    if field in {"version_available", "package_available"}:
        return _availability_string(value, field)
    raise KeyError(field)


def _validate_record_linkage(record: Mapping[str, Any], work_package: ProviderWorkPackage, field: str) -> None:
    for name, expected in (
        ("request_id", work_package.request_id),
        ("task_id", work_package.task_id),
        ("attempt_id", work_package.attempt_id),
        ("origin_attempt_id", work_package.attempt_id),
    ):
        if name in record and record[name] != expected:
            raise CandidateAvailabilityInputError(f"{field}.{name} does not match the work package")


def _validate_registry_reference(
    context: ProviderContext,
    candidate_ref: Mapping[str, Any],
    resource_ref: Mapping[str, Any],
    *,
    field: str,
) -> None:
    candidate_id = candidate_ref["candidate_id"]
    resource_id = resource_ref["resource_id"]
    candidate = context.identity.candidate(candidate_id)
    resource = context.identity.resource(resource_id)
    if "candidate_key" in candidate_ref and candidate.get("candidate_key") != candidate_ref["candidate_key"]:
        raise CandidateAvailabilityInputError(f"{field}.candidate_ref key does not match registry")
    if "resource_key" in resource_ref and resource.get("resource_key") != resource_ref["resource_key"]:
        raise CandidateAvailabilityInputError(f"{field}.resource_ref key does not match registry")
    linked_candidate_id = resource.get("candidate_id")
    if linked_candidate_id != candidate_id:
        raise CandidateAvailabilityInputError(f"{field}.resource_ref is not linked to candidate_ref")


def _validate_evidence_references(context: ProviderContext, evidence_ids: tuple[str, ...], *, field: str) -> None:
    if "storage.evidence_reference" not in context.allowed_operations:
        return
    for evidence_id in evidence_ids:
        if context.storage.get_evidence_reference(evidence_id) is None:
            raise CandidateAvailabilityInputError(f"{field} references unknown evidence_reference_id")


def _consume_bounded(context: ProviderContext, work_package: ProviderWorkPackage, resource: str, amount: int) -> None:
    """Apply both the immutable work-package ceiling and the context ceiling."""

    maximum = getattr(work_package.limits, f"max_{resource}")
    used = getattr(work_package.limits, f"used_{resource}")
    if used + amount > maximum:
        raise ResourceLimitExceededError(f"{resource} limit exceeded")
    context.consume(resource, amount)


def _preflight_records(records: Any, work_package: ProviderWorkPackage) -> tuple[Any, ...]:
    """Reject non-materialized or over-limit input before any record iteration."""

    if not isinstance(records, (list, tuple)):
        raise CandidateAvailabilityInputError("availability must be a bounded list or tuple")
    count = len(records)
    for resource in ("candidate_expansions", "candidates"):
        remaining = getattr(work_package.limits, f"max_{resource}") - getattr(
            work_package.limits, f"used_{resource}"
        )
        if count > remaining:
            raise ResourceLimitExceededError(f"{resource} limit exceeded")
    return tuple(records)


def _warning(
    *,
    code: str,
    message: str,
    task_id: str,
    candidate_id: str,
    resource_id: str,
    field: str,
    occurred_at: str,
) -> dict[str, Any]:
    warning_seed = {
        "code": code,
        "task_id": task_id,
        "candidate_id": candidate_id,
        "resource_id": resource_id,
        "field": field,
    }
    return {
        "warning_id": _deterministic_uuid(warning_seed),
        "code": code,
        "message": message,
        "occurred_at": occurred_at,
    }


def _observation(
    *,
    predicate: str,
    typed_value: Mapping[str, Any],
    candidate_id: str,
    resource_id: str,
    attempt_id: str,
    observed_at: str,
    provenance: Mapping[str, Any],
    evidence_ids: tuple[str, ...],
) -> dict[str, Any]:
    key_material = {"candidate": candidate_id, "resource": resource_id, "predicate": predicate}
    return {
        "observation_id": _deterministic_uuid({"attempt": attempt_id, **key_material}),
        "observation_key": deterministic_hash_key(key_material, key_type="observation"),
        "predicate": predicate,
        "value": deepcopy(dict(typed_value)),
        "status": "OBSERVED",
        "observed_at": observed_at,
        "origin_attempt_id": attempt_id,
        "subject_ref": candidate_id,
        "provenance": deepcopy(dict(provenance)),
        "evidence_references": list(evidence_ids),
    }


class CandidateAvailabilityAdapter:
    """Read-only adapter that translates bounded fixture records to observations."""

    def collect(self, context: ProviderContext, work_package: ProviderWorkPackage) -> ProviderResult:
        return collect_candidate_availability(context, work_package)


class CandidateAvailabilityProvider(CandidateAvailabilityAdapter):
    """Named provider implementation for the static provider registry."""


def collect_candidate_availability(context: ProviderContext, work_package: ProviderWorkPackage) -> ProviderResult:
    """Collect candidate availability from caller-supplied data only."""

    inputs = work_package.inputs
    if not isinstance(inputs, Mapping):
        raise CandidateAvailabilityInputError("work package inputs must be a mapping")
    package_context = inputs.get("package_context", inputs.get("package"))
    if package_context is None:
        package_context = {
            name: inputs[name]
            for name in (
                "candidate_ref",
                "resource_ref",
                "provenance",
                "source_provenance",
                "evidence_reference_ids",
                "evidence_references",
                "observed_at",
            )
            if name in inputs
        }
    if not isinstance(package_context, Mapping):
        raise CandidateAvailabilityInputError("package_context must be a mapping")

    records = inputs.get("availability", inputs.get("availability_data", inputs.get("candidate_availability", ())))
    if isinstance(records, Mapping):
        records = records.get("records", records.get("items", (records,)))
    records = _preflight_records(records, work_package)
    _consume_bounded(context, work_package, "candidate_expansions", len(records))

    usage = inputs.get("resource_usage", {})
    if usage is None:
        usage = {}
    if not isinstance(usage, Mapping):
        raise CandidateAvailabilityInputError("resource_usage must be a mapping")
    for name in ("network_requests", "download_bytes"):
        amount = usage.get(name, 0)
        if not isinstance(amount, int) or amount < 0:
            raise CandidateAvailabilityInputError(f"resource_usage.{name} must be a non-negative integer")
        _consume_bounded(context, work_package, name, amount)

    default_candidate, default_resource = _references(package_context, field="package_context") if package_context else (None, None)
    default_provenance = package_context.get("provenance")
    if default_provenance is None:
        default_provenance = package_context.get("source_provenance")
    default_evidence_ids = package_context.get(
        "evidence_reference_ids",
        package_context.get("evidence_references"),
    )
    default_observed_at = _observed_at(package_context, field="package_context") if package_context else "1970-01-01T00:00:00Z"

    normalized_rows: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any], tuple[str, ...], str, Mapping[str, Any]]] = []
    seen_candidates: set[str] = set()
    validated_pairs: set[tuple[str, str]] = set()
    for index, raw in enumerate(records):
        field = f"availability[{index}]"
        if not isinstance(raw, Mapping):
            raise CandidateAvailabilityInputError(f"{field} must be a mapping")
        _validate_record_linkage(raw, work_package, field)
        candidate_ref = raw.get("candidate_ref", default_candidate)
        resource_ref = raw.get("resource_ref", default_resource)
        if candidate_ref is None or resource_ref is None:
            raise CandidateAvailabilityInputError(f"{field} requires explicit candidate_ref and resource_ref")
        candidate_ref = _identity_ref(candidate_ref, "candidate", f"{field}.candidate_ref")
        resource_ref = _identity_ref(resource_ref, "resource", f"{field}.resource_ref")
        pair = (candidate_ref["candidate_id"], resource_ref["resource_id"])
        if pair not in validated_pairs:
            _validate_registry_reference(context, candidate_ref, resource_ref, field=field)
            validated_pairs.add(pair)
        seen_candidates.add(candidate_ref["candidate_id"])

        provenance_value = raw.get("provenance", raw.get("source_provenance", default_provenance))
        evidence_ids_value = raw.get(
            "evidence_reference_ids",
            raw.get("evidence_references", default_evidence_ids),
        )
        provenance, evidence_ids = _provenance(
            provenance_value,
            field=f"{field}.provenance",
            evidence_ids=evidence_ids_value,
        )
        _validate_evidence_references(context, evidence_ids, field=f"{field}.provenance.evidence_reference_ids")
        observed_at = _observed_at(raw, field=field) if "observed_at" in raw else default_observed_at
        normalized_rows.append((candidate_ref, resource_ref, provenance, evidence_ids, observed_at, raw))

    observations: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    for candidate_ref, resource_ref, provenance, evidence_ids, observed_at, raw in normalized_rows:
        candidate_id = candidate_ref["candidate_id"]
        resource_id = resource_ref["resource_id"]
        fields = (
            ("available_version", AVAILABLE_VERSION_PREDICATE, "version"),
            ("repository", REPOSITORY_PREDICATE, "string"),
            ("version_available", VERSION_AVAILABLE_PREDICATE, "boolean"),
            ("package_available", PACKAGE_AVAILABLE_PREDICATE, "boolean"),
        )
        for field, predicate, value_type in fields:
            value = _record_value(raw, field)
            if value is None:
                warnings.append(
                    _warning(
                        code="PARTIAL_RESULT" if field == "repository" else "UNKNOWN_VALUE",
                        message=f"{field} is unavailable in supplied availability data",
                        task_id=work_package.task_id,
                        candidate_id=candidate_id,
                        resource_id=resource_id,
                        field=field,
                        occurred_at=observed_at,
                    )
                )
                continue
            observations.append(
                _observation(
                    predicate=predicate,
                    typed_value={"value_type": value_type, "value": value},
                    candidate_id=candidate_id,
                    resource_id=resource_id,
                    attempt_id=work_package.attempt_id,
                    observed_at=observed_at,
                    provenance=provenance,
                    evidence_ids=evidence_ids,
                )
            )

    observations.sort(key=lambda item: (item["subject_ref"], item["predicate"], item["observation_id"]))
    warnings.sort(key=lambda item: item["warning_id"])
    if not observations:
        status = "FAILED"
    else:
        status = "PARTIAL" if warnings else "COLLECTED"
    result_seed = {
        "task_id": work_package.task_id,
        "attempt_id": work_package.attempt_id,
        "provider": CANDIDATE_AVAILABILITY_PROVIDER_ID,
        "observations": observations,
        "warnings": warnings,
    }
    raw_snapshot_ids = sorted({item["snapshot_identity_id"] for _, _, item, _, _, _ in normalized_rows})
    return ProviderResult(
        provider_result_id=_deterministic_uuid(result_seed),
        task_id=work_package.task_id,
        attempt_id=work_package.attempt_id,
        provider_name=CANDIDATE_AVAILABILITY_PROVIDER_ID,
        provider_version=CANDIDATE_AVAILABILITY_PROVIDER_VERSION,
        status=status,
        output=ObservationBatch(tuple(observations)),
        raw_snapshot_ids=tuple(raw_snapshot_ids),
        warnings=tuple(warnings),
        elapsed_seconds=0.0,
        collection_metadata={
            "candidate_ids": sorted(seen_candidates),
            "resource_ids": sorted({resource["resource_id"] for _, resource, _, _, _, _ in normalized_rows}),
        },
    )


def candidate_availability_spec() -> ProviderSpec:
    """Return the explicit static-registry specification for this provider."""

    return ProviderSpec(
        provider_id=CANDIDATE_AVAILABILITY_PROVIDER_ID,
        provider_version=CANDIDATE_AVAILABILITY_PROVIDER_VERSION,
        provider_kind="package_manager",
        provider=CandidateAvailabilityProvider(),
        supported_predicates=SUPPORTED_PREDICATES,
        allowed_operations=ALLOWED_OPERATIONS,
        timeout_seconds=10,
    )


CANDIDATE_AVAILABILITY_PROVIDER = candidate_availability_spec()
provider_spec = candidate_availability_spec
PROVIDER_SPEC = CANDIDATE_AVAILABILITY_PROVIDER
CANDIDATE_AVAILABILITY_SPEC = CANDIDATE_AVAILABILITY_PROVIDER
candidate_availability_specification = candidate_availability_spec
candidate_availability_provider = CANDIDATE_AVAILABILITY_PROVIDER.provider


__all__ = [
    "ALLOWED_OPERATIONS",
    "AVAILABLE_VERSION_PREDICATE",
    "CANDIDATE_AVAILABILITY_PROVIDER",
    "CANDIDATE_AVAILABILITY_PROVIDER_ID",
    "CANDIDATE_AVAILABILITY_PROVIDER_VERSION",
    "CANDIDATE_AVAILABILITY_SPEC",
    "PACKAGE_AVAILABLE_PREDICATE",
    "PROVIDER_SPEC",
    "REPOSITORY_PREDICATE",
    "SUPPORTED_PREDICATES",
    "VERSION_AVAILABLE_PREDICATE",
    "CandidateAvailabilityAdapter",
    "CandidateAvailabilityInputError",
    "CandidateAvailabilityProvider",
    "candidate_availability_spec",
    "candidate_availability_specification",
    "candidate_availability_provider",
    "collect_candidate_availability",
    "provider_spec",
]
