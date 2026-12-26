"""Contract validation and task/attempt-safe provider result normalization."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker

from standalone_evidence_collector.serialization.canonical import canonical_json
from standalone_evidence_collector.validation.identifiers import validate_uuid_v4

from .models import ObservationBatch, ProviderResult, ProviderSpec, ProviderWorkPackage


class ProviderOutputError(ValueError):
    """Provider output is not a frozen v1 contract object."""


class ResultLinkageError(ProviderOutputError):
    """A provider result or diagnostic points at the wrong task/attempt."""


class PartialPublicationError(ProviderOutputError):
    """Partial output cannot be published for the supplied attempt lifecycle."""


def _definitions() -> Mapping[str, Any]:
    path = Path(__file__).parents[1] / "contracts" / "v1" / "definitions.schema.json"
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _validator(name: str) -> Draft202012Validator:
    definitions = _definitions()
    schema = {"$ref": f"#/$defs/{name}", "$defs": definitions["$defs"]}
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _validate_contract(name: str, value: Any) -> None:
    errors = sorted(_validator(name).iter_errors(value), key=lambda item: [str(part) for part in item.path])
    if errors:
        error = errors[0]
        path = ".".join(str(item) for item in error.path) or "$"
        raise ProviderOutputError(f"{name} at {path}: {error.message}")
    try:
        canonical_json(value)
    except (TypeError, ValueError) as exc:
        raise ProviderOutputError(f"{name} is not canonical JSON: {exc}") from exc


def _validate_key(value: Any, field: str) -> None:
    if not isinstance(value, Mapping) or value.get("key_type") != field:
        raise ProviderOutputError(f"{field} key is malformed")
    canonical_form = value.get("canonical_form")
    digest = value.get("digest")
    if not isinstance(canonical_form, str) or not isinstance(digest, Mapping):
        raise ProviderOutputError(f"{field} key is malformed")
    expected = hashlib.sha256(canonical_form.encode("utf-8")).hexdigest()
    if digest.get("value") != expected:
        raise ProviderOutputError(f"{field} key digest does not match canonical_form")


def normalize_observation(
    observation: Mapping[str, Any],
    *,
    task_id: str,
    attempt_id: str,
    requested_predicates: tuple[str, ...] = (),
) -> dict[str, Any]:
    if not isinstance(observation, Mapping):
        raise ProviderOutputError("observation must be a mapping")
    validate_uuid_v4(task_id, field="task_id")
    validate_uuid_v4(attempt_id, field="attempt_id")
    value = deepcopy(dict(observation))
    _validate_contract("Observation", value)
    _validate_key(value["observation_key"], "observation")
    if value["origin_attempt_id"] != attempt_id:
        raise ResultLinkageError("observation origin_attempt_id does not match attempt_id")
    if requested_predicates and value["predicate"] not in requested_predicates:
        raise ProviderOutputError("observation predicate was not requested")
    return value


def _normalize_diagnostic(name: str, value: Mapping[str, Any], *, task_id: str, provider_name: str | None = None) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ProviderOutputError(f"{name} must be a mapping")
    item = deepcopy(dict(value))
    if item.get("task_id") is None:
        item["task_id"] = task_id
    elif item["task_id"] != task_id:
        raise ResultLinkageError(f"{name} task_id does not match result task_id")
    if name == "CollectionError" and provider_name is not None:
        if item.get("provider_name") is None:
            item["provider_name"] = provider_name
        elif item["provider_name"] != provider_name:
            raise ResultLinkageError("CollectionError provider_name does not match result provider")
    _validate_contract(name, item)
    return item


def _attempt_publishable(attempt: Mapping[str, Any]) -> bool:
    status = str(attempt.get("state", attempt.get("status", ""))).upper()
    publication = str(attempt.get("fact_publication", "")).upper()
    return status in {"COLLECTED", "PARTIAL"} and publication == "ACCEPTED"


def _apply_output_bounds(value: dict[str, Any], *, work_package: ProviderWorkPackage) -> None:
    output = value.get("output")
    if not isinstance(output, Mapping) or output.get("output_type") != "observation_batch":
        return
    observations = output.get("observations")
    if not isinstance(observations, list):
        return
    inputs = work_package.inputs
    requested_limits: dict[str, int] = {}
    for name in ("max_observations", "max_output_bytes"):
        limit = inputs.get(name)
        if limit is None:
            continue
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ProviderOutputError(f"{name} must be a non-negative integer")
        requested_limits[name] = limit
    if not requested_limits:
        return

    original_count = len(observations)
    retained = observations
    reasons: list[str] = []
    max_observations = requested_limits.get("max_observations")
    if max_observations is not None and len(retained) > max_observations:
        retained = retained[:max_observations]
        reasons.append("max_observations")

    def candidate(count: int, *, include_metadata: bool = True) -> dict[str, Any]:
        candidate_value = deepcopy(value)
        candidate_output = dict(output)
        candidate_output["observations"] = retained[:count]
        candidate_value["output"] = candidate_output
        metadata = dict(candidate_value.get("collection_metadata") or {})
        if include_metadata and (reasons or count != original_count):
            candidate_reasons = list(reasons)
            if count != original_count and max_output_bytes is not None and "max_output_bytes" not in candidate_reasons:
                candidate_reasons.append("max_output_bytes")
            metadata.update(
                {
                    "observations_before_truncation": original_count,
                    "observations_after_truncation": count,
                    "output_truncated": count != original_count,
                    "truncation_reason": "+".join(candidate_reasons) if candidate_reasons else "max_output_bytes",
                }
            )
        if metadata:
            candidate_value["collection_metadata"] = metadata
        return candidate_value

    def serialized_size(candidate_value: dict[str, Any]) -> int:
        candidate_metadata = dict(candidate_value.get("collection_metadata") or {})
        candidate_metadata["serialized_output_bytes"] = 0
        candidate_value["collection_metadata"] = candidate_metadata
        for _ in range(8):
            size = len(canonical_json(candidate_value).encode("utf-8"))
            if candidate_metadata["serialized_output_bytes"] == size:
                return size
            candidate_metadata["serialized_output_bytes"] = size
        return len(canonical_json(candidate_value).encode("utf-8"))

    max_output_bytes = requested_limits.get("max_output_bytes")
    if max_output_bytes is not None:
        low, high = 0, len(retained)
        best: dict[str, Any] | None = None
        while low <= high:
            middle = (low + high) // 2
            trial = candidate(middle)
            size = serialized_size(trial)
            if size <= max_output_bytes:
                best = trial
                low = middle + 1
            else:
                high = middle - 1
        if best is None:
            raise ProviderOutputError("provider output exceeds max_output_bytes even with zero observations")
        retained = best["output"]["observations"]
        if len(retained) != original_count and "max_output_bytes" not in reasons:
            reasons.append("max_output_bytes")

    truncated = len(retained) != original_count
    if truncated:
        output["observations"] = retained
        metadata = dict(value.get("collection_metadata") or {})
        metadata.update(
            {
                "observations_before_truncation": original_count,
                "observations_after_truncation": len(retained),
                "output_truncated": True,
                "truncation_reason": "+".join(reasons),
            }
        )
        value["collection_metadata"] = metadata
        if str(value.get("status", "")).upper() in {"SUCCESS", "COLLECTED"}:
            value["status"] = "PARTIAL"
    if max_output_bytes is not None:
        output_size = serialized_size(value)
        if output_size > max_output_bytes:
            raise ProviderOutputError("provider output metadata exceeds max_output_bytes")
        metadata = dict(value.get("collection_metadata") or {})
        metadata["serialized_output_bytes"] = output_size
        value["collection_metadata"] = metadata


def normalize_provider_result(
    result: ProviderResult | Mapping[str, Any],
    *,
    work_package: ProviderWorkPackage,
    specification: ProviderSpec,
    attempt: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(attempt, Mapping):
        raise ResultLinkageError("attempt is required and must be a mapping")
    if attempt.get("attempt_id") != work_package.attempt_id or attempt.get("task_id") != work_package.task_id:
        raise ResultLinkageError("attempt does not belong to work package")
    attempt_result_id = attempt.get("provider_result_id")
    if attempt_result_id is not None:
        validate_uuid_v4(attempt_result_id, field="attempt.provider_result_id")
    if isinstance(result, ProviderResult):
        value = result.to_record()
    elif isinstance(result, Mapping):
        value = deepcopy(dict(result))
    else:
        raise ProviderOutputError("provider result must be ProviderResult or a mapping")
    if value.get("task_id") != work_package.task_id or value.get("attempt_id") != work_package.attempt_id:
        raise ResultLinkageError("provider result task_id/attempt_id does not match work package")
    if value.get("provider_name") != specification.provider_id or value.get("provider_version") != specification.provider_version:
        raise ResultLinkageError("provider result provider identity does not match its specification")
    validate_uuid_v4(work_package.task_id, field="task_id")
    validate_uuid_v4(work_package.attempt_id, field="attempt_id")
    if attempt_result_id not in (None, value.get("provider_result_id")):
        raise ResultLinkageError("attempt provider_result_id does not match result")
    output = value.get("output")
    if not isinstance(output, Mapping):
        raise ProviderOutputError("provider result output must be a typed mapping")
    output = deepcopy(dict(output))
    value["output"] = output
    if output.get("output_type") == "observation_batch":
        observations = output.get("observations")
        if not isinstance(observations, list):
            raise ProviderOutputError("observation_batch observations must be a list")
        output["observations"] = [
            normalize_observation(
                item,
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                requested_predicates=work_package.requested_predicates,
            )
            for item in observations
        ]
    errors = value.get("errors", ())
    warnings = value.get("warnings", ())
    if not isinstance(errors, list) or not isinstance(warnings, list):
        raise ProviderOutputError("errors and warnings must be lists")
    value["errors"] = errors
    value["warnings"] = warnings
    for index, item in enumerate(errors):
        value["errors"][index] = _normalize_diagnostic(
            "CollectionError", item, task_id=work_package.task_id, provider_name=specification.provider_id
        )
    for index, item in enumerate(warnings):
        value["warnings"][index] = _normalize_diagnostic("CollectionWarning", item, task_id=work_package.task_id)
    error_ids = [item["error_id"] for item in errors]
    warning_ids = [item["warning_id"] for item in warnings]
    if value.get("error_ids") not in (None, error_ids):
        raise ResultLinkageError("error_ids do not match errors")
    if value.get("warning_ids") not in (None, warning_ids):
        raise ResultLinkageError("warning_ids do not match warnings")
    value["error_ids"] = error_ids
    value["warning_ids"] = warning_ids
    capabilities = value.get("capabilities")
    if capabilities is not None and tuple(capabilities) != specification.capabilities:
        raise ResultLinkageError("provider result capabilities do not match its specification")
    if specification.capabilities:
        value["capabilities"] = list(specification.capabilities)
    _apply_output_bounds(value, work_package=work_package)
    status = str(value.get("status", "")).upper()
    if status == "PARTIAL" and not _attempt_publishable(attempt):
        observations = value.get("output", {}).get("observations", [])
        if observations:
            raise PartialPublicationError("partial observations require a publishable PARTIAL attempt")
    if status in {"FAILED", "TIMEOUT", "BLOCKED", "SKIPPED", "NOT_APPLICABLE"}:
        if value.get("output", {}).get("observations"):
            raise PartialPublicationError(f"{status} attempts cannot publish observations")
    _validate_contract("ProviderResult", value)
    return value


def run_provider(
    specification: ProviderSpec,
    context: Any,
    work_package: ProviderWorkPackage,
    *,
    attempt: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Invoke the explicitly registered provider and normalize its result."""

    if work_package.provider_id != specification.provider_id:
        raise ResultLinkageError("work package provider_id does not match specification")
    if not work_package.allowed_operations <= specification.allowed_operations:
        raise ResultLinkageError("work package requests undeclared provider operations")
    if not context.allowed_operations <= work_package.allowed_operations:
        raise ResultLinkageError("provider context exposes operations outside the work package")
    result = specification.provider.collect(context, work_package)
    return normalize_provider_result(result, work_package=work_package, specification=specification, attempt=attempt)


__all__ = [
    "PartialPublicationError",
    "ProviderOutputError",
    "ResultLinkageError",
    "normalize_observation",
    "normalize_provider_result",
    "run_provider",
]
