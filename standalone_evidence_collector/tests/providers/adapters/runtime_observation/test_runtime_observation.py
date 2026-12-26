from __future__ import annotations

import copy
import unittest

from standalone_evidence_collector.providers.context import ProviderContext
from standalone_evidence_collector.providers.models import ProviderWorkPackage, ResourceLimits
from standalone_evidence_collector.providers.normalization import run_provider
from standalone_evidence_collector.providers.adapters.runtime_observation import (
    PROVIDER_SPEC,
    SUPPORTED_PREDICATES,
)


TASK = "11111111-1111-4111-8111-111111111111"
ATTEMPT = "22222222-2222-4222-8222-222222222222"
REQUEST = "33333333-3333-4333-8333-333333333333"
SOURCE = "44444444-4444-4444-8444-444444444444"
ACQUISITION = "55555555-5555-4555-8555-555555555555"
SNAPSHOT = "66666666-6666-4666-8666-666666666666"
CONTENT = "77777777-7777-4777-8777-777777777777"
EVIDENCE = "88888888-8888-4888-8888-888888888888"
OBSERVED = "2026-01-01T00:00:00Z"


def record(**values):
    return {
        "provenance": {"source_identity_id": SOURCE, "acquisition_event_id": ACQUISITION, "snapshot_identity_id": SNAPSHOT, "content_identity_id": CONTENT, "locator": {"kind": "provider_record", "value": "runtime-fixture"}},
        "evidence_reference_ids": [EVIDENCE],
        "observed_at": OBSERVED,
        **values,
    }


def inputs():
    return {
        "process_records": [record(name="python", pid=123)],
        "library_records": [record(name="libssl.so", loaded=True, version="3")],
        "endpoint_records": [record(endpoint="http://127.0.0.1:8080/health", state="LISTENING")],
        "runtime_identity_records": [record(container_identifier="container-123", runtime_version="runc 1.2")],
        "component_usage_records": [record(name="openssl", version="3.1.4", location="usr/lib/libssl.so", runtime_used=True)],
    }


def package(data, predicates=SUPPORTED_PREDICATES, limits=None):
    return ProviderWorkPackage(REQUEST, TASK, ATTEMPT, PROVIDER_SPEC.provider_id, data, tuple(predicates), limits=limits or ResourceLimits(max_candidates=20, max_candidate_expansions=20, max_snapshot_bytes=100000, max_provider_timeout_seconds=1))


def attempt(status="COLLECTED"):
    return {"attempt_id": ATTEMPT, "task_id": TASK, "state": status, "fact_publication": "ACCEPTED"}


def context_for(work_package):
    return ProviderContext(object(), object(), allowed_operations=set(), limits=work_package.limits)


class RuntimeObservationTests(unittest.TestCase):
    def test_valid_runtime_metadata_is_normalized_and_linked(self):
        data = inputs()
        work_package = package(data)
        result = run_provider(PROVIDER_SPEC, context_for(work_package), work_package, attempt=attempt())
        self.assertEqual(result["status"], "COLLECTED")
        self.assertEqual({item["predicate"] for item in result["output"]["observations"]}, set(SUPPORTED_PREDICATES))
        self.assertEqual(result["raw_snapshot_ids"], [SNAPSHOT])
        self.assertFalse(result["collection_metadata"]["execution_performed"])
        self.assertEqual(result["collection_metadata"]["identity_basis"], "runtime")
        for item in result["output"]["observations"]:
            self.assertEqual(item["origin_attempt_id"], ATTEMPT)
            self.assertEqual(item["evidence_references"], [EVIDENCE])

    def test_component_usage_is_distinct_from_filesystem_presence(self):
        data = {"filesystem_presence_records": [record(name="only-on-disk", version="1", location="usr/lib/unused.so", present=True)]}
        work_package = package(data, ("component.name", "component.version", "component.location"))
        result = run_provider(PROVIDER_SPEC, context_for(work_package), work_package, attempt=attempt("PARTIAL"))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["output"]["observations"], [])
        self.assertEqual(len(result["warnings"]), 3)

    def test_unloaded_library_does_not_become_runtime_usage(self):
        work_package = package({"library_records": [record(name="libunused.so", loaded=False)]}, ("runtime.library",))
        result = run_provider(PROVIDER_SPEC, context_for(work_package), work_package, attempt=attempt("PARTIAL"))
        self.assertEqual(result["output"]["observations"], [])
        self.assertEqual(result["warnings"][0]["code"], "UNKNOWN_VALUE")

    def test_runtime_identity_rejects_image_identity(self):
        work_package = package({"runtime_identity_records": [record(container_identifier="c", image_digest="sha256:bad")]}, ("container.identifier",))
        result = run_provider(PROVIDER_SPEC, context_for(work_package), work_package, attempt=attempt())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["errors"][0]["code"], "SCHEMA_FAILED")

    def test_endpoint_credentials_are_rejected(self):
        work_package = package({"endpoint_records": [record(endpoint="http://user:pass@example.test")]}, ("runtime.endpoint",))
        result = run_provider(PROVIDER_SPEC, context_for(work_package), work_package, attempt=attempt())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["errors"][0]["code"], "SCHEMA_FAILED")

    def test_limits_block_before_publication(self):
        limits = ResourceLimits(max_candidates=1, max_candidate_expansions=20, max_snapshot_bytes=100000, max_provider_timeout_seconds=1)
        work_package = package(inputs(), limits=limits)
        result = run_provider(PROVIDER_SPEC, context_for(work_package), work_package, attempt=attempt())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["errors"][0]["code"], "POLICY_BLOCKED")
        self.assertEqual(result["output"]["observations"], [])

    def test_deterministic_and_read_only(self):
        data = inputs()
        original = copy.deepcopy(data)
        first_package = package(data)
        second_package = package(data)
        first = run_provider(PROVIDER_SPEC, context_for(first_package), first_package, attempt=attempt())
        second = run_provider(PROVIDER_SPEC, context_for(second_package), second_package, attempt=attempt())
        self.assertEqual(first, second)
        self.assertEqual(data, original)


if __name__ == "__main__":
    unittest.main()

