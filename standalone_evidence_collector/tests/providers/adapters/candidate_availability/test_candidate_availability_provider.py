from dataclasses import replace
import unittest

from standalone_evidence_collector.identity import IdentityRegistry
from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderOutputError,
    ProviderWorkPackage,
    ResourceLimitExceededError,
    ResourceLimits,
    run_provider,
)
from standalone_evidence_collector.providers.adapters.candidate_availability import (
    CANDIDATE_AVAILABILITY_PROVIDER,
    CandidateAvailabilityInputError,
)


REQUEST_ID = "00000000-0000-4000-8000-000000000101"
TASK_ID = "00000000-0000-4000-8000-000000000102"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000103"
SOURCE_ID = "00000000-0000-4000-8000-000000000104"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000105"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000106"
CONTENT_ID = "00000000-0000-4000-8000-000000000107"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000108"


class EmptyStorage:
    def get_evidence_reference(self, evidence_reference_id):
        return None


class UnboundedAvailability:
    def __deepcopy__(self, memo):
        return self

    def __iter__(self):
        raise AssertionError("unbounded availability must not be iterated")


class CandidateAvailabilityTests(unittest.TestCase):
    def test_provider_spec_allows_ten_second_resource_timeout(self):
        self.assertEqual(10, CANDIDATE_AVAILABILITY_PROVIDER.timeout_seconds)

    def setUp(self):
        self.registry = IdentityRegistry()
        self.candidate = self.registry.register_candidate(
            "package",
            "openssl",
            identity={"purl": "pkg:apk/alpine/openssl@3.1.4"},
            candidate_id="00000000-0000-4000-8000-000000000109",
        )
        self.resource = self.registry.register_resource(
            "repository",
            {"kind": "repository", "value": "https://repo.example.invalid/alpine"},
            candidate_id=self.candidate["candidate_id"],
            resource_id="00000000-0000-4000-8000-000000000110",
        )
        self.context = ProviderContext(
            self.registry,
            EmptyStorage(),
            allowed_operations={"identity.candidate", "identity.resource"},
            limits=ResourceLimits(
                max_candidates=2,
                max_candidate_expansions=2,
                max_provider_timeout_seconds=5,
            ),
        )
        self.package = ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id=CANDIDATE_AVAILABILITY_PROVIDER.provider_id,
            inputs=self._inputs(),
            requested_predicates=CANDIDATE_AVAILABILITY_PROVIDER.supported_predicates,
            allowed_operations=frozenset({"identity.candidate", "identity.resource"}),
            limits=ResourceLimits(
                max_candidates=2,
                max_candidate_expansions=2,
                max_provider_timeout_seconds=5,
            ),
            timeout_seconds=1,
        )

    def _inputs(self, **record_changes):
        record = {
            "available_version": "3.1.5",
            "repository": "https://repo.example.invalid/alpine",
            "version_available": True,
            "package_available": True,
        }
        record.update(record_changes)
        return {
            "package_context": {
                "candidate_ref": {
                    "candidate_id": self.candidate["candidate_id"],
                    "candidate_key": self.candidate["candidate_key"],
                },
                "resource_ref": {
                    "resource_id": self.resource["resource_id"],
                    "resource_key": self.resource["resource_key"],
                },
                "provenance": {
                    "source_identity_id": SOURCE_ID,
                    "acquisition_event_id": ACQUISITION_ID,
                    "snapshot_identity_id": SNAPSHOT_ID,
                    "content_identity_id": CONTENT_ID,
                    "evidence_reference_ids": [EVIDENCE_ID],
                    "locator": {"kind": "provider_record", "value": "availability[0]"},
                },
                "observed_at": "2026-12-06T00:00:01Z",
            },
            "availability": [record],
            "resource_usage": {"network_requests": 0, "download_bytes": 0},
        }

    def test_available_candidate_emits_four_provenanced_observations(self):
        result = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, self.package).to_record()
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual(4, len(result["output"]["observations"]))
        self.assertEqual([], result["warnings"])
        self.assertEqual({self.candidate["candidate_id"]}, {item["subject_ref"] for item in result["output"]["observations"]})
        for observation in result["output"]["observations"]:
            self.assertEqual(ATTEMPT_ID, observation["origin_attempt_id"])
            self.assertEqual([EVIDENCE_ID], observation["evidence_references"])
            self.assertEqual(SNAPSHOT_ID, observation["provenance"]["snapshot_identity_id"])

    def test_unavailable_fields_are_partial_typed_warnings(self):
        package = replace(
            self.package,
            inputs=self._inputs(
                version_available=False,
                package_available=False,
                available_version=None,
                repository=None,
            ),
        )
        result = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package).to_record()
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(2, len(result["output"]["observations"]))
        self.assertEqual(2, len(result["warnings"]))
        self.assertEqual({"UNKNOWN_VALUE", "PARTIAL_RESULT"}, {item["code"] for item in result["warnings"]})

    def test_boolean_predicates_reject_string_encoding(self):
        package = replace(self.package, inputs=self._inputs(version_available="true"))
        with self.assertRaises(CandidateAvailabilityInputError):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package)

    def test_partial_data_keeps_known_observations(self):
        package = ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id=CANDIDATE_AVAILABILITY_PROVIDER.provider_id,
            inputs=self._inputs(repository=None),
            requested_predicates=CANDIDATE_AVAILABILITY_PROVIDER.supported_predicates,
            allowed_operations=frozenset({"identity.candidate", "identity.resource"}),
            limits=ResourceLimits(max_candidates=2, max_candidate_expansions=2, max_provider_timeout_seconds=5),
        )
        result = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package).to_record()
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(3, len(result["output"]["observations"]))
        self.assertEqual("PARTIAL_RESULT", result["warnings"][0]["code"])

    def test_no_input_is_failed_without_observations(self):
        result = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(
            self.context,
            replace(self.package, inputs={**self._inputs(), "availability": []}),
        ).to_record()
        self.assertEqual("FAILED", result["status"])
        self.assertEqual([], result["output"]["observations"])

    def test_zero_observation_input_is_failed_without_downgrading_partial_data(self):
        result = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(
            self.context,
            replace(
                self.package,
                inputs=self._inputs(
                    available_version=None,
                    repository=None,
                    version_available=None,
                    package_available=None,
                ),
            ),
        ).to_record()
        self.assertEqual("FAILED", result["status"])
        self.assertEqual([], result["output"]["observations"])

    def test_identity_key_and_linkage_mismatches_are_rejected(self):
        bad_key = self._inputs()
        bad_key["package_context"]["candidate_ref"]["candidate_key"] = self.resource["resource_key"]
        with self.assertRaises(CandidateAvailabilityInputError):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(
                self.context, replace(self.package, inputs=bad_key)
            )

        bad_linkage = self._inputs()
        bad_linkage["availability"][0]["task_id"] = "00000000-0000-4000-8000-000000000111"
        with self.assertRaises(CandidateAvailabilityInputError):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(
                self.context, replace(self.package, inputs=bad_linkage)
            )

    def test_invalid_version_and_repository_shapes_are_rejected(self):
        for changes in ({"available_version": {"version": "3.1.5"}}, {"repository": ["https://repo.example.invalid"]}):
            with self.subTest(changes=changes), self.assertRaises(ProviderOutputError):
                CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(
                    self.context, replace(self.package, inputs=self._inputs(**changes))
                )

    def test_candidate_expansion_and_network_download_limits_are_enforced(self):
        package = ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id=CANDIDATE_AVAILABILITY_PROVIDER.provider_id,
            inputs={**self._inputs(), "resource_usage": {"network_requests": 1, "download_bytes": 1}},
            requested_predicates=CANDIDATE_AVAILABILITY_PROVIDER.supported_predicates,
            allowed_operations=frozenset({"identity.candidate", "identity.resource"}),
            limits=ResourceLimits(max_candidates=2, max_candidate_expansions=2, max_provider_timeout_seconds=5),
        )
        with self.assertRaises(ResourceLimitExceededError):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package)

        package = ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id=CANDIDATE_AVAILABILITY_PROVIDER.provider_id,
            inputs=self._inputs(),
            requested_predicates=CANDIDATE_AVAILABILITY_PROVIDER.supported_predicates,
            allowed_operations=frozenset({"identity.candidate", "identity.resource"}),
            limits=ResourceLimits(max_candidates=2, max_candidate_expansions=0, max_provider_timeout_seconds=5),
        )
        with self.assertRaises((CandidateAvailabilityInputError, ResourceLimitExceededError)):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package)

    def test_candidate_limit_is_rejected_before_record_iteration(self):
        package = replace(
            self.package,
            inputs={**self._inputs(), "availability": [object()]},
            limits=ResourceLimits(max_candidates=0, max_candidate_expansions=2, max_provider_timeout_seconds=5),
        )
        with self.assertRaises(ResourceLimitExceededError):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package)

    def test_unbounded_availability_input_is_rejected_without_iteration(self):
        package = replace(self.package, inputs={**self._inputs(), "availability": UnboundedAvailability()})
        with self.assertRaises(CandidateAvailabilityInputError):
            CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, package)

    def test_output_is_deterministic_and_normalizes_through_provider_boundary(self):
        first = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(self.context, self.package).to_record()
        second_context = ProviderContext(
            self.registry,
            EmptyStorage(),
            allowed_operations={"identity.candidate", "identity.resource"},
            limits=ResourceLimits(max_candidates=2, max_candidate_expansions=2, max_provider_timeout_seconds=5),
        )
        second = CANDIDATE_AVAILABILITY_PROVIDER.provider.collect(second_context, self.package).to_record()
        self.assertEqual(first, second)
        normalized = run_provider(
            CANDIDATE_AVAILABILITY_PROVIDER,
            second_context,
            self.package,
            attempt={"task_id": TASK_ID, "attempt_id": ATTEMPT_ID, "state": "COLLECTED", "fact_publication": "ACCEPTED"},
        )
        self.assertEqual("COLLECTED", normalized["status"])


if __name__ == "__main__":
    unittest.main()
