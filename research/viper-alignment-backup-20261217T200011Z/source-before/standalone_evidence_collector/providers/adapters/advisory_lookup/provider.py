"""Read-only adaptation of caller-supplied advisory records.

This provider deliberately does not contact an advisory service.  Its output
contains source claims about vulnerability ranges and fixed versions; it does
not verify that a claim applies to the current component or target.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import datetime
from typing import Any, Mapping
from uuid import UUID

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.providers.models import ObservationBatch, ProviderResult, ProviderSpec
from standalone_evidence_collector.providers.normalization import ProviderOutputError
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


ADVISORY_LOOKUP_PROVIDER_ID = "advisory-lookup"
ADVISORY_LOOKUP_PROVIDER_VERSION = "0.1.0"
VULNERABILITY_ID_PREDICATE = "vulnerability.id"
AFFECTED_RANGE_PREDICATE = "vulnerability.affected_range"
FIXED_VERSION_PREDICATE = "vulnerability.fixed_version"
SCANNER_FINDING_PREDICATE = "scanner.finding"
COMPLETENESS_PREDICATE = "collection.completeness"
FRESHNESS_PREDICATE = "collection.freshness"
SUPPORTED_PREDICATES = (
    VULNERABILITY_ID_PREDICATE,
    AFFECTED_RANGE_PREDICATE,
    FIXED_VERSION_PREDICATE,
    SCANNER_FINDING_PREDICATE,
    COMPLETENESS_PREDICATE,
    FRESHNESS_PREDICATE,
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
_RECORD_FIELDS = frozenset(
    {
        "vulnerability_id",
        "id",
        "cve",
        "affected_range",
        "fixed_version",
        "scanner_finding",
        "finding",
        "affected",
        "applicable",
        "subject_ref",
        "finding_subject_id",
        "provenance",
        "evidence_reference_ids",
        "evidence_references",
        "observed_at",
        "completeness",
        "freshness",
        "request_id",
        "task_id",
        "attempt_id",
        "origin_attempt_id",
    }
)


class AdvisoryLookupInputError(ProviderOutputError):
    """Supplied advisory data is malformed or insufficient for publication."""


class AdvisoryApplicabilityError(AdvisoryLookupInputError):
    """Advisory claims cannot be presented as verified target applicability."""


def _deterministic_uuid(seed_type: str, value: Any) -> str:
    digest = bytearray(hashlib.sha256(canonical_bytes({"seed_type": seed_type, "value": value})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _non_empty(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryLookupInputError(f"{field} must be a non-empty string")
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _non_empty(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdvisoryLookupInputError(f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise AdvisoryLookupInputError(f"{field} must include an explicit UTC offset")
    return value


def _typed_key(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise AdvisoryLookupInputError(f"{field} must be a deterministic identity key")
    try:
        expected = deterministic_hash_key(json.loads(value["canonical_form"]), key_type=value["key_type"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AdvisoryLookupInputError(f"{field} is malformed") from exc
    if dict(value) != expected:
        raise AdvisoryLookupInputError(f"{field} does not match its canonical identity material")
    return deepcopy(dict(expected))


def _subject(value: Any, *, field: str) -> tuple[str | None, dict[str, Any] | None, str]:
    if value is None:
        return None, None, ""
    if isinstance(value, str):
        validate_uuid_v4(value, field=field)
        return value, None, value
    if not isinstance(value, Mapping):
        raise AdvisoryLookupInputError(f"{field} must be a UUID_V4 or identity reference")
    subject_id = value.get("subject_id", value.get("finding_id"))
    if subject_id is None:
        raise AdvisoryLookupInputError(f"{field}.subject_id is required")
    validate_uuid_v4(subject_id, field=f"{field}.subject_id")
    if "subject_key" in value:
        _typed_key(value["subject_key"], f"{field}.subject_key")
    return subject_id, None, subject_id


def _provenance(value: Any, *, field: str, evidence_ids: Any) -> tuple[dict[str, Any], tuple[str, ...]]:
    if not isinstance(value, Mapping):
        raise AdvisoryLookupInputError(f"{field} must be an explicit provenance mapping")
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
            raise AdvisoryLookupInputError(f"{field}.{name} is required")
        if name != "locator":
            try:
                validate_uuid_v4(value[name], field=f"{field}.{name}")
            except ValueError as exc:
                raise AdvisoryLookupInputError(str(exc)) from exc
            result[name] = value[name]
            continue
        locator = value[name]
        if not isinstance(locator, Mapping) or set(locator) - {"kind", "value", "start", "end", "fragment"}:
            raise AdvisoryLookupInputError(f"{field}.locator is malformed")
        if locator.get("kind") not in _LOCATOR_KINDS:
            raise AdvisoryLookupInputError(f"{field}.locator.kind is unsupported")
        _non_empty(locator.get("value"), f"{field}.locator.value")
        range_kind = locator["kind"] in {"line_range", "byte_range", "command_output_range"}
        if range_kind:
            if any(not isinstance(locator.get(name), int) or locator[name] < 0 for name in ("start", "end")):
                raise AdvisoryLookupInputError(f"{field}.locator range is malformed")
        elif "start" in locator or "end" in locator:
            raise AdvisoryLookupInputError(f"{field}.locator ranges are unsupported")
        if "fragment" in locator and not isinstance(locator["fragment"], str):
            raise AdvisoryLookupInputError(f"{field}.locator.fragment must be a string")
        result[name] = deepcopy(dict(locator))
    if not isinstance(evidence_ids, (list, tuple)) or not evidence_ids:
        raise AdvisoryLookupInputError(f"{field}.evidence_reference_ids must be non-empty")
    normalized = []
    for index, evidence_id in enumerate(evidence_ids):
        try:
            validate_uuid_v4(evidence_id, field=f"{field}.evidence_reference_ids[{index}]")
        except ValueError as exc:
            raise AdvisoryLookupInputError(str(exc)) from exc
        normalized.append(evidence_id)
    if len(normalized) != len(set(normalized)):
        raise AdvisoryLookupInputError(f"{field}.evidence_reference_ids must not contain duplicates")
    return result, tuple(normalized)


def _records(value: Any) -> tuple[Mapping[str, Any], ...]:
    if value is None:
        return ()
    if isinstance(value, Mapping):
        value = value.get("records", value.get("items", (value,)))
    if not isinstance(value, (list, tuple)):
        raise AdvisoryLookupInputError("advisories must be a bounded list or tuple")
    return tuple(value)


def _references(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) or not item for item in value):
        raise AdvisoryLookupInputError("vulnerability_references must be a list of non-empty strings")
    if len(value) != len(set(value)):
        raise AdvisoryLookupInputError("vulnerability_references must not contain duplicates")
    return tuple(value)


def _claim(record: Mapping[str, Any], field: str) -> str | None:
    value = record.get(field)
    if value is None:
        return None
    return _non_empty(value, field)


def _warning(code: str, message: str, task_id: str, *, evidence_ids: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "warning_id": _deterministic_uuid("advisory.warning", {"task_id": task_id, "code": code, "message": message}),
        "code": code,
        "message": message,
        "occurred_at": "1970-01-01T00:00:00Z",
        "task_id": task_id,
        **({"evidence_reference_ids": list(evidence_ids)} if evidence_ids else {}),
    }


def _observation(
    *,
    predicate: str,
    value: str,
    status: str,
    subject_token: str,
    subject_ref: str | None,
    subject_proposal: Mapping[str, Any] | None,
    attempt_id: str,
    observed_at: str,
    provenance: Mapping[str, Any],
    evidence_ids: tuple[str, ...],
) -> dict[str, Any]:
    key_material = {
        "predicate": predicate,
        "subject": subject_token,
        "value": value,
        "source_identity_id": provenance["source_identity_id"],
        "locator": provenance["locator"],
    }
    item = {
        "observation_id": _deterministic_uuid("advisory.observation", {"attempt": attempt_id, **key_material}),
        "observation_key": deterministic_hash_key(key_material, key_type="observation"),
        "predicate": predicate,
        "value": {"value_type": "string", "value": value},
        "status": status,
        "observed_at": observed_at,
        "origin_attempt_id": attempt_id,
        "provenance": deepcopy(dict(provenance)),
        "evidence_references": list(evidence_ids),
        "notes": "advisory_claim;applicability=UNKNOWN",
    }
    if subject_ref is not None:
        item["subject_ref"] = subject_ref
    else:
        item["subject_proposal"] = deepcopy(dict(subject_proposal or {}))
    return item


def _validate_linkage(record: Mapping[str, Any], work_package: Any, field: str) -> None:
    for name, expected in (
        ("request_id", work_package.request_id),
        ("task_id", work_package.task_id),
        ("attempt_id", work_package.attempt_id),
        ("origin_attempt_id", work_package.attempt_id),
    ):
        if name in record and record[name] != expected:
            raise AdvisoryLookupInputError(f"{field}.{name} does not match the work package")


def _typed_value_observations(
    record: Mapping[str, Any],
    *,
    vulnerability_id: str,
    subject_ref: str | None,
    subject_proposal: Mapping[str, Any],
    subject_token: str,
    task_id: str,
    attempt_id: str,
    observed_at: str,
    provenance: Mapping[str, Any],
    evidence_ids: tuple[str, ...],
    requested: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    observations: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    claims = (
        (VULNERABILITY_ID_PREDICATE, vulnerability_id),
        (AFFECTED_RANGE_PREDICATE, _claim(record, "affected_range")),
        (FIXED_VERSION_PREDICATE, _claim(record, "fixed_version")),
    )
    for predicate, value in claims:
        if predicate not in requested:
            continue
        if value is None:
            if predicate != VULNERABILITY_ID_PREDICATE:
                warnings.append(
                    _warning(
                        "UNKNOWN_VALUE",
                        f"{predicate} is unavailable; missing advisory data is not negative evidence",
                        task_id,
                        evidence_ids=evidence_ids,
                    )
                )
            continue
        observations.append(
            _observation(
                predicate=predicate,
                value=value,
                status="OBSERVED",
                subject_token=subject_token,
                subject_ref=subject_ref,
                subject_proposal=subject_proposal,
                attempt_id=attempt_id,
                observed_at=observed_at,
                provenance=provenance,
                evidence_ids=evidence_ids,
            )
        )
    if SCANNER_FINDING_PREDICATE in requested:
        finding = record.get("scanner_finding", record.get("finding"))
        if finding is not None:
            finding = _non_empty(finding, "scanner_finding")
            observations.append(
                _observation(
                    predicate=SCANNER_FINDING_PREDICATE,
                    value=finding,
                    status="OBSERVED",
                    subject_token=subject_token,
                    subject_ref=subject_ref,
                    subject_proposal=subject_proposal,
                    attempt_id=attempt_id,
                    observed_at=observed_at,
                    provenance=provenance,
                    evidence_ids=evidence_ids,
                )
            )
    return observations, warnings


def collect_advisories(context: Any, work_package: Any) -> ProviderResult:
    inputs = work_package.inputs
    requested = set(work_package.requested_predicates)
    unsupported = sorted(requested - set(SUPPORTED_PREDICATES))
    if unsupported:
        raise AdvisoryLookupInputError(f"unsupported predicates: {unsupported}")
    if not requested:
        raise AdvisoryLookupInputError("at least one advisory predicate is required")

    records = _records(inputs.get("advisories", inputs.get("advisory_records", inputs.get("records"))))
    usage = inputs.get("resource_usage", {})
    if usage is None:
        usage = {}
    if not isinstance(usage, Mapping):
        raise AdvisoryLookupInputError("resource_usage must be a mapping")
    for name in ("network_requests", "download_bytes"):
        amount = usage.get(name, 0)
        if not isinstance(amount, int) or amount < 0:
            raise AdvisoryLookupInputError(f"resource_usage.{name} must be a non-negative integer")
        if amount:
            raise ResourceLimitExceededError(f"advisory lookup does not permit {name}")

    references = _references(inputs.get("vulnerability_references", inputs.get("requested_vulnerabilities")))
    snapshot_size = len(canonical_bytes({"advisories": records, "vulnerability_references": references}))
    for resource, amount, message in (
        ("candidates", len(records), "advisory record limit exceeded"),
        ("candidate_expansions", len(records), "advisory candidate expansion limit exceeded"),
        ("snapshot_bytes", snapshot_size, "advisory input exceeds max_snapshot_bytes"),
    ):
        remaining = getattr(work_package.limits, f"max_{resource}") - getattr(work_package.limits, f"used_{resource}")
        if amount > remaining:
            raise ResourceLimitExceededError(message)
    if context is not None:
        context.consume("candidates", len(records))
        context.consume("candidate_expansions", len(records))
        context.consume("snapshot_bytes", snapshot_size)
    default_provenance = inputs.get("provenance")
    default_evidence = inputs.get("evidence_reference_ids", inputs.get("evidence_references"))
    default_observed_at = inputs.get("observed_at")
    if default_observed_at is not None:
        default_observed_at = _timestamp(default_observed_at, "observed_at")
    raw_snapshot_ids = inputs.get("raw_snapshot_ids", ())
    if not isinstance(raw_snapshot_ids, (list, tuple)):
        raise AdvisoryLookupInputError("raw_snapshot_ids must be a bounded list or tuple")
    for index, snapshot_id in enumerate(raw_snapshot_ids):
        validate_uuid_v4(snapshot_id, field=f"raw_snapshot_ids[{index}]")
    if len(raw_snapshot_ids) != len(set(raw_snapshot_ids)):
        raise AdvisoryLookupInputError("raw_snapshot_ids must not contain duplicates")

    observations: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    found: set[str] = set()
    source_ids: set[str] = set()
    applicability = "UNKNOWN"
    for index, raw in enumerate(records):
        field = f"advisories[{index}]"
        if not isinstance(raw, Mapping):
            raise AdvisoryLookupInputError(f"{field} must be a mapping")
        unsupported_fields = sorted(set(raw) - _RECORD_FIELDS)
        if unsupported_fields:
            raise AdvisoryLookupInputError(f"{field} contains unsupported fields: {unsupported_fields}")
        _validate_linkage(raw, work_package, field)
        vulnerability_id = raw.get("vulnerability_id", raw.get("id", raw.get("cve")))
        vulnerability_id = _non_empty(vulnerability_id, f"{field}.vulnerability_id")
        found.add(vulnerability_id)
        if raw.get("affected") is False or raw.get("applicable") is False:
            # A negative flag is not sufficient to publish a NOT_AFFECTED fact.
            warnings.append(
                _warning(
                    "UNKNOWN_VALUE",
                    f"{field} contains a negative applicability flag; applicability remains UNKNOWN",
                    work_package.task_id,
                )
            )
        if raw.get("applicable") is True or raw.get("affected") is True:
            applicability = "UNKNOWN"
        provenance_value = raw.get("provenance", default_provenance)
        evidence_value = raw.get("evidence_reference_ids", raw.get("evidence_references", default_evidence))
        provenance, evidence_ids = _provenance(provenance_value, field=f"{field}.provenance", evidence_ids=evidence_value)
        source_ids.add(provenance["source_identity_id"])
        observed_at = _timestamp(raw.get("observed_at", default_observed_at), f"{field}.observed_at")
        subject_value = raw.get("subject_ref", raw.get("finding_subject_id"))
        subject_ref, _unused, subject_token = _subject(subject_value, field=f"{field}.subject_ref")
        subject_proposal = {
            "discovery_ref": _deterministic_uuid(
                "advisory.finding.proposal",
                {"request_id": work_package.request_id, "task_id": work_package.task_id, "vulnerability_id": vulnerability_id},
            ),
            "subject_kind": "finding",
            "attributes": {"vulnerability_id": vulnerability_id},
        }
        if not subject_token:
            subject_token = subject_proposal["discovery_ref"]
        row_observations, row_warnings = _typed_value_observations(
            raw,
            vulnerability_id=vulnerability_id,
            subject_ref=subject_ref,
            subject_proposal=subject_proposal,
            subject_token=subject_token,
            attempt_id=work_package.attempt_id,
            observed_at=observed_at,
            provenance=provenance,
            evidence_ids=evidence_ids,
            requested=requested,
            task_id=work_package.task_id,
        )
        observations.extend(row_observations)
        warnings.extend(row_warnings)
        if COMPLETENESS_PREDICATE in requested or FRESHNESS_PREDICATE in requested:
            completeness = raw.get("completeness", "UNKNOWN")
            freshness = raw.get("freshness", "UNKNOWN")
            for predicate, value in ((COMPLETENESS_PREDICATE, completeness), (FRESHNESS_PREDICATE, freshness)):
                if predicate not in requested:
                    continue
                value = _non_empty(value, f"{field}.{predicate.rsplit('.', 1)[1]}")
                observations.append(
                    _observation(
                        predicate=predicate,
                        value=value,
                        status="UNKNOWN" if value == "UNKNOWN" else "OBSERVED",
                        subject_token=subject_token,
                        subject_ref=subject_ref,
                        subject_proposal=subject_proposal,
                        attempt_id=work_package.attempt_id,
                        observed_at=observed_at,
                        provenance=provenance,
                        evidence_ids=evidence_ids,
                    )
                )

    missing = sorted(set(references) - found)
    for vulnerability_id in missing:
        warnings.append(
            _warning(
                "UNKNOWN_VALUE",
                f"no supplied advisory record for {vulnerability_id}; absence is not negative evidence",
                work_package.task_id,
            )
        )
    if not records and references:
        warnings.append(
            _warning(
                "UNKNOWN_VALUE",
                "no advisory records were supplied; applicability is UNKNOWN, not NOT_AFFECTED",
                work_package.task_id,
            )
        )
    if not records and not references:
        warnings.append(
            _warning(
                "UNKNOWN_VALUE",
                "no advisory records or vulnerability references were supplied",
                work_package.task_id,
            )
        )

    observations.sort(key=lambda item: (item["predicate"], item["observation_id"]))
    warnings = sorted({item["warning_id"]: item for item in warnings}.values(), key=lambda item: item["warning_id"])
    status = "PARTIAL" if warnings else "COLLECTED"
    result_seed = {
        "request_id": work_package.request_id,
        "task_id": work_package.task_id,
        "attempt_id": work_package.attempt_id,
        "provider_id": ADVISORY_LOOKUP_PROVIDER_ID,
        "observations": observations,
        "warnings": warnings,
    }
    return ProviderResult(
        provider_result_id=_deterministic_uuid("advisory.provider_result", result_seed),
        task_id=work_package.task_id,
        attempt_id=work_package.attempt_id,
        provider_name=ADVISORY_LOOKUP_PROVIDER_ID,
        provider_version=ADVISORY_LOOKUP_PROVIDER_VERSION,
        status=status,
        output=ObservationBatch(tuple(observations)),
        raw_snapshot_ids=tuple(sorted(set(raw_snapshot_ids) | {item["provenance"]["snapshot_identity_id"] for item in observations})),
        warnings=tuple(warnings),
        elapsed_seconds=0.0,
        collection_metadata={
            "source_identity_ids": sorted(source_ids),
            "requested_vulnerability_references": list(references),
            "unresolved_vulnerability_references": missing,
            "applicability_status": applicability,
            "network_requests": 0,
            "download_bytes": 0,
        },
    )


class AdvisoryLookupProvider:
    """Provider entry point with no network or identity mutation capability."""

    def collect(self, context: Any, work_package: Any) -> ProviderResult:
        return collect_advisories(context, work_package)


def advisory_lookup_specification() -> ProviderSpec:
    return ProviderSpec(
        provider_id=ADVISORY_LOOKUP_PROVIDER_ID,
        provider_version=ADVISORY_LOOKUP_PROVIDER_VERSION,
        provider_kind="registry",
        provider=AdvisoryLookupProvider(),
        supported_predicates=SUPPORTED_PREDICATES,
        allowed_operations=ALLOWED_OPERATIONS,
        timeout_seconds=1,
    )


ADVISORY_LOOKUP_SPEC = advisory_lookup_specification()


__all__ = [
    "ADVISORY_LOOKUP_PROVIDER_ID",
    "ADVISORY_LOOKUP_PROVIDER_VERSION",
    "ADVISORY_LOOKUP_SPEC",
    "ALLOWED_OPERATIONS",
    "SUPPORTED_PREDICATES",
    "AdvisoryApplicabilityError",
    "AdvisoryLookupInputError",
    "AdvisoryLookupProvider",
    "advisory_lookup_specification",
    "collect_advisories",
]
