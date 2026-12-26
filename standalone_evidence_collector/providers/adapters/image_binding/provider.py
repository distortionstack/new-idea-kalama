"""Provider-infrastructure wrapper for the read-only Trivy image binder."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from standalone_evidence_collector.providers.models import ObservationBatch, ProviderResult, ProviderSpec
from standalone_evidence_collector.providers.normalization import ProviderOutputError

from .adapter import (
    ImageBindingAdapter,
    ImageBindingError,
    InputSequenceLimitError,
    MalformedProvenanceError,
    _deterministic_uuid,
)


IMAGE_BINDING_PROVIDER_ID = "trivy-image-binding"
IMAGE_BINDING_PROVIDER_VERSION = "0.1.0"
SUPPORTED_PREDICATES = ("target.image.digest", "target.image.reference")
ALLOWED_OPERATIONS = frozenset({"identity.subject", "identity.records"})


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _error(error: Exception, *, task_id: str, provider_result_id: str) -> dict[str, Any]:
    code = "SCHEMA_FAILED" if isinstance(error, (MalformedProvenanceError, ProviderOutputError)) else (
        "PROVIDER_FAILED" if isinstance(error, InputSequenceLimitError) else "IDENTITY_MISMATCH"
    )
    details = {"binding_error": error.code, **error.details} if isinstance(error, ImageBindingError) else {
        "binding_error": "INVALID_NORMALIZED_OBSERVATION"
    }
    return {
        "error_id": _deterministic_uuid(
            "image-binding-error",
            {
                "provider_result_id": provider_result_id,
                "task_id": task_id,
                "code": code,
                "message": str(error),
                "details": details,
            },
        ),
        "code": code,
        "message": str(error),
        "severity": "error",
        "occurred_at": _now(),
        "task_id": task_id,
        "details": details,
    }


class TrivyImageBindingProvider:
    """Provider entry point; it never mutates the identity registry."""

    def __init__(self, adapter: ImageBindingAdapter | None = None) -> None:
        self.adapter = adapter or ImageBindingAdapter()

    def collect(self, context: Any, work_package: Any) -> ProviderResult:
        result_id = _deterministic_uuid(
            "image-binding-provider-result",
            {
                "provider_id": IMAGE_BINDING_PROVIDER_ID,
                "provider_version": IMAGE_BINDING_PROVIDER_VERSION,
                "request_id": work_package.request_id,
                "task_id": work_package.task_id,
                "attempt_id": work_package.attempt_id,
                "inputs": work_package.inputs,
            },
        )
        try:
            observations = self.adapter.bind_observations(context, work_package)
        except (ImageBindingError, ProviderOutputError) as exc:
            return ProviderResult(
                provider_result_id=result_id,
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                provider_name=IMAGE_BINDING_PROVIDER_ID,
                provider_version=IMAGE_BINDING_PROVIDER_VERSION,
                status="FAILED",
                output=ObservationBatch(()),
                raw_snapshot_ids=tuple(work_package.inputs.get("raw_snapshot_ids", ())),
                errors=(_error(exc, task_id=work_package.task_id, provider_result_id=result_id),),
                elapsed_seconds=0.0,
            )
        return ProviderResult(
            provider_result_id=result_id,
            task_id=work_package.task_id,
            attempt_id=work_package.attempt_id,
            provider_name=IMAGE_BINDING_PROVIDER_ID,
            provider_version=IMAGE_BINDING_PROVIDER_VERSION,
            status="COLLECTED",
            output=ObservationBatch(observations),
            raw_snapshot_ids=tuple(work_package.inputs.get("raw_snapshot_ids", ())),
            errors=(),
            elapsed_seconds=0.0,
        )


ImageBindingProvider = TrivyImageBindingProvider


def image_binding_specification() -> ProviderSpec:
    return ProviderSpec(
        provider_id=IMAGE_BINDING_PROVIDER_ID,
        provider_version=IMAGE_BINDING_PROVIDER_VERSION,
        provider_kind="scanner",
        provider=TrivyImageBindingProvider(),
        supported_predicates=SUPPORTED_PREDICATES,
        allowed_operations=ALLOWED_OPERATIONS,
        timeout_seconds=10,
    )


__all__ = [
    "ALLOWED_OPERATIONS",
    "IMAGE_BINDING_PROVIDER_ID",
    "IMAGE_BINDING_PROVIDER_VERSION",
    "ImageBindingProvider",
    "TrivyImageBindingProvider",
    "image_binding_specification",
]
