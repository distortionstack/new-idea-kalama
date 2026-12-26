"""Static read-only provider for imported component identity evidence."""

from __future__ import annotations

from typing import Any

from standalone_evidence_collector.providers.models import ObservationBatch, ProviderResult, ProviderSpec

from .adapter import ComponentIdentityAdapter, SUPPORTED_PREDICATES, _deterministic_uuid, records_from_inputs


class ComponentIdentityProvider:
    """Provider entry point; it never writes to the context or identity registry."""

    def __init__(self, adapter: ComponentIdentityAdapter | None = None) -> None:
        self.adapter = adapter or ComponentIdentityAdapter()

    def collect(self, context: Any, work_package: Any) -> ProviderResult:
        inputs = work_package.inputs
        record_limit = min(
            work_package.limits.max_candidates - work_package.limits.used_candidates,
            work_package.limits.max_candidate_expansions - work_package.limits.used_candidate_expansions,
        )
        records = records_from_inputs(inputs, max_records=record_limit)
        if context is not None:
            context.consume("candidates", len(records))
            context.consume("candidate_expansions", len(records))
        adaptation = self.adapter.adapt(
            records,
            requested_predicates=work_package.requested_predicates,
            attempt_id=work_package.attempt_id,
            provenance=inputs.get("provenance"),
            evidence_references=inputs.get("evidence_references", inputs.get("evidence_reference_ids")),
            observed_at=inputs.get("observed_at"),
            raw_snapshot_ids=inputs.get("raw_snapshot_ids"),
            max_records=record_limit,
            seed_context={
                "request_id": work_package.request_id,
                "task_id": work_package.task_id,
                "provider_id": work_package.provider_id,
            },
        )
        result_seed = {
            "request_id": work_package.request_id,
            "task_id": work_package.task_id,
            "attempt_id": work_package.attempt_id,
            "provider_id": work_package.provider_id,
            "provider_version": PROVIDER_VERSION,
            "requested_predicates": work_package.requested_predicates,
            "inputs": inputs,
            "raw_snapshot_ids": adaptation.raw_snapshot_ids,
            "observations": adaptation.observations,
        }
        return ProviderResult(
            provider_result_id=_deterministic_uuid("component.identity.provider_result", result_seed),
            task_id=work_package.task_id,
            attempt_id=work_package.attempt_id,
            provider_name=work_package.provider_id,
            provider_version=PROVIDER_VERSION,
            status="COLLECTED",
            output=ObservationBatch(adaptation.observations),
            raw_snapshot_ids=adaptation.raw_snapshot_ids,
            errors=(),
            warnings=(),
            elapsed_seconds=0.0,
        )


PROVIDER_ID = "component-identity"
PROVIDER_VERSION = "1.0.0"
COMPONENT_IDENTITY_PROVIDER = ComponentIdentityProvider()
COMPONENT_IDENTITY_PROVIDER_SPEC = ProviderSpec(
    provider_id=PROVIDER_ID,
    provider_version=PROVIDER_VERSION,
    provider_kind="package_manager",
    provider=COMPONENT_IDENTITY_PROVIDER,
    supported_predicates=SUPPORTED_PREDICATES,
    allowed_operations=frozenset(),
    timeout_seconds=10,
)
PROVIDER_SPEC = COMPONENT_IDENTITY_PROVIDER_SPEC


__all__ = [
    "COMPONENT_IDENTITY_PROVIDER",
    "COMPONENT_IDENTITY_PROVIDER_SPEC",
    "ComponentIdentityProvider",
    "PROVIDER_ID",
    "PROVIDER_SPEC",
    "PROVIDER_VERSION",
]
