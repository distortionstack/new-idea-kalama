import copy
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Barrier
import unittest

from standalone_evidence_collector.providers import (
    DuplicateProviderError,
    OperationNotAllowedError,
    PartialPublicationError,
    ProviderContext,
    ProviderOutputError,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
    ResourceLimitExceededError,
    ResourceLimits,
    ResultLinkageError,
    StaticProviderRegistry,
    UnknownProviderError,
    normalize_provider_result,
)
from standalone_evidence_collector.providers.context import ResourceLedger


ROOT = Path(__file__).parents[2]
REQUEST_ID = "00000000-0000-4000-8000-000000000001"
TASK_ID = "00000000-0000-4000-8000-000000000012"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000013"
OTHER_ATTEMPT_ID = "00000000-0000-4000-8000-000000000017"


class FakeProvider:
    def collect(self, context, work_package):
        raise AssertionError("not called in this test")


class FakeIdentity:
    def records(self):
        return {"subjects": [], "candidates": [], "resources": []}

    def candidate(self, candidate_id):
        return {"candidate_id": candidate_id}


class FakeStorage:
    def read_content(self, content_identity_id):
        return b"12345"


def work_package(**changes):
    values = {
        "request_id": REQUEST_ID,
        "task_id": TASK_ID,
        "attempt_id": ATTEMPT_ID,
        "provider_id": "trivy-import",
        "inputs": {"source": "fixture"},
        "requested_predicates": ("component.name",),
        "allowed_operations": frozenset(),
        "limits": ResourceLimits(max_snapshot_bytes=5, max_provider_timeout_seconds=10),
        "timeout_seconds": 2,
    }
    values.update(changes)
    return ProviderWorkPackage(**values)


def specification(**changes):
    values = {
        "provider_id": "trivy-import",
        "provider_version": "0.1.0",
        "provider_kind": "manual",
        "provider": FakeProvider(),
        "supported_predicates": ("component.name",),
    }
    values.update(changes)
    return ProviderSpec(**values)


class ProviderInfrastructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = json.loads((ROOT / "fixtures" / "valid" / "complete_partial_bundle.json").read_text())
        cls.result = fixture["provider_results"][0]
        cls.attempt = fixture["attempts"][0]

    def test_static_registry_rejects_unknown_and_duplicate_providers(self):
        registry = StaticProviderRegistry([specification(provider_id="fixture", provider_version="1.0.0")])
        self.assertIs(registry.get("fixture"), registry.specifications()[0])
        with self.assertRaises(UnknownProviderError):
            registry.get("missing")
        with self.assertRaises(DuplicateProviderError):
            StaticProviderRegistry([specification(), specification()])

    def test_optional_observation_limit_truncates_and_records_metadata(self):
        package = work_package(
            inputs={"source": "fixture", "max_observations": 1},
            requested_predicates=("component.name", "component.version"),
        )
        value = normalize_provider_result(self.result, work_package=package, specification=specification(), attempt=self.attempt)
        self.assertEqual("PARTIAL", value["status"])
        self.assertEqual(1, len(value["output"]["observations"]))
        self.assertEqual(True, value["collection_metadata"]["output_truncated"])
        self.assertEqual(2, value["collection_metadata"]["observations_before_truncation"])

    def test_optional_output_byte_limit_is_enforced(self):
        package = work_package(
            inputs={"source": "fixture", "max_output_bytes": 1_000_000},
            requested_predicates=("component.name", "component.version"),
        )
        value = normalize_provider_result(self.result, work_package=package, specification=specification(), attempt=self.attempt)
        from standalone_evidence_collector.serialization.canonical import canonical_json

        serialized_size = len(canonical_json(value).encode())
        self.assertLessEqual(serialized_size, 1_000_000)
        self.assertEqual(value["collection_metadata"]["serialized_output_bytes"], serialized_size)

    def test_impossible_output_byte_limit_is_rejected(self):
        package = work_package(inputs={"source": "fixture", "max_output_bytes": 1})
        with self.assertRaises(ProviderOutputError):
            normalize_provider_result(self.result, work_package=package, specification=specification(), attempt=self.attempt)

    def test_capabilities_are_deterministic_typed_prerequisites(self):
        spec = specification(capabilities=("z.capability", "a.capability"))
        self.assertEqual(("a.capability", "z.capability"), spec.capabilities)
        self.assertEqual(
            (
                {"kind": "capability", "capability": "a.capability"},
                {"kind": "capability", "capability": "z.capability"},
            ),
            spec.scheduler_prerequisites(),
        )
        registry = StaticProviderRegistry([specification(provider_id="a", capabilities=("a.capability",)), ProviderSpec(
            provider_id="other", provider_version="1.0.0", provider_kind="manual", provider=FakeProvider(),
            supported_predicates=("component.name",), capabilities=("b.capability",)
        )])
        self.assertEqual(("a.capability", "b.capability"), registry.capabilities())

    def test_context_exposes_only_declared_read_operations(self):
        context = ProviderContext(
            FakeIdentity(),
            FakeStorage(),
            allowed_operations={"identity.records"},
            limits=ResourceLimits(max_candidates=0, max_snapshot_bytes=0, max_provider_timeout_seconds=5),
        )
        self.assertFalse(hasattr(context.identity, "register_subject"))
        self.assertFalse(hasattr(context.storage, "put_content"))
        self.assertEqual([], context.identity.records()["candidates"])
        with self.assertRaises(OperationNotAllowedError):
            context.storage.read_content("00000000-0000-4000-8000-000000000020")

    def test_private_references_are_not_reachable_through_provider_views(self):
        context = ProviderContext(
            FakeIdentity(),
            FakeStorage(),
            allowed_operations={"identity.records", "storage.read_content"},
            limits=ResourceLimits(max_snapshot_bytes=5, max_provider_timeout_seconds=5),
        )
        for target, name in (
            (context.identity, "_registry"),
            (context.identity, "_context"),
            (context.storage, "_store"),
            (context.storage, "_context"),
            (context, "_limits"),
            (context, "_usage"),
        ):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    getattr(target, name)

    def test_limits_and_work_package_cannot_be_mutated_or_raise_ceilings(self):
        limits = ResourceLimits(max_snapshot_bytes=4, max_provider_timeout_seconds=5)
        package = work_package(limits=limits, timeout_seconds=2)
        with self.assertRaises(AttributeError):
            limits.max_snapshot_bytes = 100
        with self.assertRaises(AttributeError):
            package.limits = ResourceLimits(max_snapshot_bytes=100, max_provider_timeout_seconds=5)
        with self.assertRaises(AttributeError):
            package.limits.max_snapshot_bytes = 100
        with self.assertRaises(AttributeError):
            package.limits.__dict__
        context = ProviderContext(
            FakeIdentity(),
            FakeStorage(),
            allowed_operations={"storage.read_content"},
            limits=limits,
        )
        with self.assertRaises(ResourceLimitExceededError):
            context.consume("snapshot_bytes", 5)

    def test_context_enforces_snapshot_byte_limit(self):
        context = ProviderContext(
            FakeIdentity(),
            FakeStorage(),
            allowed_operations={"storage.read_content"},
            limits=ResourceLimits(max_snapshot_bytes=4, max_provider_timeout_seconds=5),
        )
        with self.assertRaises(ResourceLimitExceededError):
            context.storage.read_content("00000000-0000-4000-8000-000000000020")

    def test_shared_ledger_is_thread_safe_across_contexts(self):
        limits = ResourceLimits(max_candidates=1, max_provider_timeout_seconds=5)
        ledger = ResourceLedger(limits)
        contexts = [
            ProviderContext(FakeIdentity(), FakeStorage(), allowed_operations=set(), limits=limits, ledger=ledger)
            for _ in range(2)
        ]
        barrier = Barrier(2)

        def consume(context):
            barrier.wait()
            try:
                context.consume("candidates")
            except ResourceLimitExceededError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = sorted(executor.map(consume, contexts))
        self.assertEqual([False, True], outcomes)
        self.assertEqual({"candidates": 1, "candidate_expansions": 0, "network_requests": 0, "download_bytes": 0, "snapshot_bytes": 0}, dict(ledger.usage))

    def test_result_linkage_rejects_cross_task_and_cross_attempt_references(self):
        spec = specification(supported_predicates=("component.version", "component.name"))
        package = work_package(requested_predicates=("component.version", "component.name"), limits=ResourceLimits(max_provider_timeout_seconds=10))
        with self.assertRaises(ProviderOutputError):
            malformed = copy.deepcopy(self.result)
            del malformed["output"]["observations"][0]["value"]
            normalize_provider_result(malformed, work_package=package, specification=spec, attempt=self.attempt)
        with self.assertRaises(ProviderOutputError):
            malformed = copy.deepcopy(self.result)
            malformed["output"]["observations"][0]["origin_attempt_id"] = OTHER_ATTEMPT_ID
            normalize_provider_result(malformed, work_package=package, specification=spec, attempt=self.attempt)
        with self.assertRaises(ResultLinkageError):
            malformed = copy.deepcopy(self.result)
            malformed["task_id"] = "00000000-0000-4000-8000-000000000018"
            normalize_provider_result(malformed, work_package=package, specification=spec, attempt=self.attempt)

    def test_malformed_diagnostics_and_cross_task_diagnostics_are_rejected(self):
        spec = specification(supported_predicates=("component.version", "component.name"))
        package = work_package(requested_predicates=("component.version", "component.name"), limits=ResourceLimits(max_provider_timeout_seconds=10))
        malformed = copy.deepcopy(self.result)
        malformed["errors"] = [{"code": "NOT_A_CODE", "message": "bad", "severity": "error", "occurred_at": "bad"}]
        with self.assertRaises(ProviderOutputError):
            normalize_provider_result(malformed, work_package=package, specification=spec, attempt=self.attempt)
        malformed = copy.deepcopy(self.result)
        malformed["warnings"] = [{"warning_id": "00000000-0000-4000-8000-000000000019", "code": "UNKNOWN_VALUE", "message": "foreign", "occurred_at": "2026-12-06T00:00:00Z", "task_id": "00000000-0000-4000-8000-000000000018"}]
        with self.assertRaises(ResultLinkageError):
            normalize_provider_result(malformed, work_package=package, specification=spec, attempt=self.attempt)

    def test_partial_output_is_preserved_only_for_publishable_attempt(self):
        spec = specification(supported_predicates=("component.version", "component.name"))
        package = work_package(requested_predicates=("component.version", "component.name"), limits=ResourceLimits(max_provider_timeout_seconds=10))
        rejected_attempt = dict(self.attempt, fact_publication="REJECTED")
        with self.assertRaises(PartialPublicationError):
            normalize_provider_result(self.result, work_package=package, specification=spec, attempt=rejected_attempt)
        normalized = normalize_provider_result(self.result, work_package=package, specification=spec, attempt=self.attempt)
        self.assertEqual(TASK_ID, normalized["task_id"])
        self.assertEqual(ATTEMPT_ID, normalized["attempt_id"])
        self.assertEqual("PARTIAL", normalized["status"])

        for state in ("TIMEOUT", "SUPERSEDED"):
            with self.subTest(state=state), self.assertRaises(PartialPublicationError):
                normalize_provider_result(
                    self.result,
                    work_package=package,
                    specification=spec,
                    attempt=dict(self.attempt, state=state),
                )

    def test_attempt_provider_result_linkage_is_checked_before_output(self):
        spec = specification(supported_predicates=("component.version", "component.name"))
        package = work_package(
            requested_predicates=("component.version", "component.name"),
            limits=ResourceLimits(max_provider_timeout_seconds=10),
        )
        with self.assertRaises(ResultLinkageError):
            normalize_provider_result(
                self.result,
                work_package=package,
                specification=spec,
                attempt=dict(self.attempt, provider_result_id="00000000-0000-4000-8000-000000000018"),
            )

    def test_partial_normalization_requires_an_attempt(self):
        spec = specification(supported_predicates=("component.version", "component.name"))
        package = work_package(
            requested_predicates=("component.version", "component.name"),
            limits=ResourceLimits(max_provider_timeout_seconds=10),
        )
        with self.assertRaises(ResultLinkageError):
            normalize_provider_result(self.result, work_package=package, specification=spec)

    def test_diagnostics_are_linked_to_task_and_result_is_schema_shaped(self):
        spec = specification(supported_predicates=("component.version", "component.name"))
        package = work_package(requested_predicates=("component.version", "component.name"), limits=ResourceLimits(max_provider_timeout_seconds=10))
        result = copy.deepcopy(self.result)
        result["errors"] = [{
            "error_id": "00000000-0000-4000-8000-000000000019",
            "code": "PROVIDER_FAILED",
            "message": "fixture warning",
            "severity": "error",
            "occurred_at": "2026-12-06T00:00:00Z",
        }]
        result["warnings"] = [{
            "warning_id": "00000000-0000-4000-8000-000000000020",
            "code": "PARTIAL_RESULT",
            "message": "one item unavailable",
            "occurred_at": "2026-12-06T00:00:00Z",
        }]
        normalized = normalize_provider_result(result, work_package=package, specification=spec, attempt=self.attempt)
        self.assertEqual(TASK_ID, normalized["errors"][0]["task_id"])
        self.assertEqual(TASK_ID, normalized["warnings"][0]["task_id"])
        self.assertEqual([normalized["errors"][0]["error_id"]], normalized["error_ids"])
        self.assertEqual([normalized["warnings"][0]["warning_id"]], normalized["warning_ids"])


if __name__ == "__main__":
    unittest.main()
