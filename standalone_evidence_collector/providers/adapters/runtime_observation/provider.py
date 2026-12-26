"""Static provider for explicit runtime observations."""

from __future__ import annotations

from typing import Any

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.providers.models import ObservationBatch, ProviderResult, ProviderSpec

from .adapter import RUNTIME_OBSERVATION_PROVIDER_ID, RUNTIME_OBSERVATION_PROVIDER_VERSION, SUPPORTED_PREDICATES, RuntimeObservationAdapter, RuntimeObservationValidationError, _id


class RuntimeObservationProvider:
    def __init__(self, adapter: RuntimeObservationAdapter | None = None) -> None:
        self.adapter = adapter or RuntimeObservationAdapter()

    def collect(self, context: Any, work_package: Any) -> ProviderResult:
        try:
            adaptation = self.adapter.adapt(work_package.inputs, requested_predicates=work_package.requested_predicates, task_id=work_package.task_id, attempt_id=work_package.attempt_id, limits=work_package.limits)
            total = sum(adaptation.counts.values())
            if context is not None:
                context.consume("candidates", total); context.consume("candidate_expansions", total)
            result_id = _id({"request_id": work_package.request_id, "task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "observations": adaptation.observations})
            return ProviderResult(result_id, work_package.task_id, work_package.attempt_id, work_package.provider_id, RUNTIME_OBSERVATION_PROVIDER_VERSION, "PARTIAL" if adaptation.warnings else "COLLECTED", ObservationBatch(adaptation.observations), adaptation.raw_snapshot_ids, warnings=adaptation.warnings, collection_metadata={"record_counts": dict(adaptation.counts), "execution_performed": False, "identity_basis": "runtime"})
        except ResourceLimitExceededError as exc:
            return self._failed(work_package, "POLICY_BLOCKED", str(exc))
        except (RuntimeObservationValidationError, TypeError, ValueError) as exc:
            return self._failed(work_package, "SCHEMA_FAILED", str(exc))

    @staticmethod
    def _failed(work_package: Any, code: str, message: str) -> ProviderResult:
        error = {"error_id": _id({"task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "code": code, "message": message}), "code": code, "message": message, "severity": "error", "occurred_at": "1970-01-01T00:00:00Z"}
        return ProviderResult(_id({"failed": error}), work_package.task_id, work_package.attempt_id, work_package.provider_id, RUNTIME_OBSERVATION_PROVIDER_VERSION, "FAILED", ObservationBatch(()), (), errors=(error,))


RUNTIME_OBSERVATION_PROVIDER = RuntimeObservationProvider()
runtime_observation_provider = RUNTIME_OBSERVATION_PROVIDER
RUNTIME_OBSERVATION_PROVIDER_SPEC = ProviderSpec(RUNTIME_OBSERVATION_PROVIDER_ID, RUNTIME_OBSERVATION_PROVIDER_VERSION, "runtime", RUNTIME_OBSERVATION_PROVIDER, SUPPORTED_PREDICATES, allowed_operations=frozenset(), read_only=True)
PROVIDER_SPEC = RUNTIME_OBSERVATION_PROVIDER_SPEC
RUNTIME_OBSERVATION_SPEC = RUNTIME_OBSERVATION_PROVIDER_SPEC
runtime_observation_specification = RUNTIME_OBSERVATION_PROVIDER_SPEC


def create_provider_spec() -> ProviderSpec:
    return ProviderSpec(RUNTIME_OBSERVATION_PROVIDER_ID, RUNTIME_OBSERVATION_PROVIDER_VERSION, "runtime", RuntimeObservationProvider(), SUPPORTED_PREDICATES, allowed_operations=frozenset(), read_only=True)


__all__ = ["PROVIDER_SPEC", "RUNTIME_OBSERVATION_PROVIDER", "RUNTIME_OBSERVATION_PROVIDER_ID", "RUNTIME_OBSERVATION_PROVIDER_SPEC", "RUNTIME_OBSERVATION_PROVIDER_VERSION", "RUNTIME_OBSERVATION_SPEC", "RuntimeObservationProvider", "create_provider_spec", "runtime_observation_provider", "runtime_observation_specification"]

