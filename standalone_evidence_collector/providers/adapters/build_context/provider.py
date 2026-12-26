"""Static provider for explicit Dockerfile/build-context declarations."""

from __future__ import annotations

from typing import Any

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.providers.models import ObservationBatch, ProviderResult, ProviderSpec

from .adapter import (
    BUILD_CONTEXT_PROVIDER_ID,
    BUILD_CONTEXT_PROVIDER_VERSION,
    BuildContextAdapter,
    BuildContextValidationError,
    SUPPORTED_PREDICATES,
    _deterministic_uuid,
)


class BuildContextProvider:
    """Collect declared build evidence without filesystem or command access."""

    def __init__(self, adapter: BuildContextAdapter | None = None) -> None:
        self.adapter = adapter or BuildContextAdapter()

    def collect(self, context: Any, work_package: Any) -> ProviderResult:
        inputs = work_package.inputs
        try:
            adaptation = self.adapter.adapt(
                inputs,
                requested_predicates=work_package.requested_predicates,
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                limits=work_package.limits,
            )
            total_records = sum(adaptation.counts.values())
            if context is not None:
                context.consume("candidates", total_records)
                context.consume("candidate_expansions", total_records)
            seed = {
                "request_id": work_package.request_id,
                "task_id": work_package.task_id,
                "attempt_id": work_package.attempt_id,
                "inputs": inputs,
                "predicates": work_package.requested_predicates,
                "observations": adaptation.observations,
            }
            return ProviderResult(
                provider_result_id=_deterministic_uuid(seed),
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                provider_name=work_package.provider_id,
                provider_version=BUILD_CONTEXT_PROVIDER_VERSION,
                status="PARTIAL" if adaptation.warnings else "COLLECTED",
                output=ObservationBatch(adaptation.observations),
                raw_snapshot_ids=adaptation.raw_snapshot_ids,
                errors=(),
                warnings=adaptation.warnings,
                elapsed_seconds=0.0,
                collection_metadata={
                    "record_counts": dict(adaptation.counts),
                    "execution_performed": False,
                },
            )
        except ResourceLimitExceededError as exc:
            return self._failed(work_package, "POLICY_BLOCKED", str(exc))
        except (BuildContextValidationError, TypeError, ValueError) as exc:
            return self._failed(work_package, "SCHEMA_FAILED", str(exc))

    @staticmethod
    def _failed(work_package: Any, code: str, message: str) -> ProviderResult:
        error = {
            "error_id": _deterministic_uuid({"task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "code": code, "message": message}),
            "code": code,
            "message": message,
            "severity": "error",
            "occurred_at": work_package.inputs.get("observed_at", "1970-01-01T00:00:00Z"),
        }
        return ProviderResult(
            provider_result_id=_deterministic_uuid({"failed": error}),
            task_id=work_package.task_id,
            attempt_id=work_package.attempt_id,
            provider_name=work_package.provider_id,
            provider_version=BUILD_CONTEXT_PROVIDER_VERSION,
            status="FAILED",
            output=ObservationBatch(()),
            raw_snapshot_ids=(),
            errors=(error,),
            warnings=(),
            elapsed_seconds=0.0,
        )


BUILD_CONTEXT_PROVIDER = BuildContextProvider()
build_context_provider = BUILD_CONTEXT_PROVIDER
BUILD_CONTEXT_PROVIDER_SPEC = ProviderSpec(
    provider_id=BUILD_CONTEXT_PROVIDER_ID,
    provider_version=BUILD_CONTEXT_PROVIDER_VERSION,
    provider_kind="local_file",
    provider=BUILD_CONTEXT_PROVIDER,
    supported_predicates=SUPPORTED_PREDICATES,
    allowed_operations=frozenset(),
    read_only=True,
)
PROVIDER_SPEC = BUILD_CONTEXT_PROVIDER_SPEC
BUILD_CONTEXT_SPEC = BUILD_CONTEXT_PROVIDER_SPEC
build_context_specification = BUILD_CONTEXT_PROVIDER_SPEC


def create_provider_spec() -> ProviderSpec:
    """Create an isolated deterministic provider specification."""

    return ProviderSpec(
        provider_id=BUILD_CONTEXT_PROVIDER_ID,
        provider_version=BUILD_CONTEXT_PROVIDER_VERSION,
        provider_kind="local_file",
        provider=BuildContextProvider(),
        supported_predicates=SUPPORTED_PREDICATES,
        allowed_operations=frozenset(),
        read_only=True,
    )


__all__ = [
    "BUILD_CONTEXT_PROVIDER",
    "BUILD_CONTEXT_PROVIDER_ID",
    "BUILD_CONTEXT_PROVIDER_SPEC",
    "BUILD_CONTEXT_PROVIDER_VERSION",
    "BUILD_CONTEXT_SPEC",
    "BuildContextProvider",
    "BuildContextValidationError",
    "PROVIDER_SPEC",
    "SUPPORTED_PREDICATES",
    "build_context_provider",
    "build_context_specification",
    "create_provider_spec",
]

