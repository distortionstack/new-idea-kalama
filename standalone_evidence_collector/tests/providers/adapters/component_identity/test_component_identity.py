import unittest

from standalone_evidence_collector.providers import ProviderWorkPackage, ResourceLimits, normalize_provider_result
from standalone_evidence_collector.providers.adapters.component_identity import (
    ComponentFieldConflictError,
    ComponentIdentityAdapter,
    ComponentIdentityProvider,
    InvalidPurlError,
    OriginAttemptMismatchError,
    records_from_inputs,
    UnsupportedPredicateError,
    COMPONENT_IDENTITY_PROVIDER_SPEC,
)
from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.validation.identifiers import validate_uuid_v4


ATTEMPT = "00000000-0000-4000-8000-000000000013"
TASK = "00000000-0000-4000-8000-000000000012"
REQUEST = "00000000-0000-4000-8000-000000000001"
SOURCE = "00000000-0000-4000-8000-000000000006"
ACQUISITION = "00000000-0000-4000-8000-000000000007"
SNAPSHOT = "00000000-0000-4000-8000-000000000009"
CONTENT = "00000000-0000-4000-8000-000000000008"
EVIDENCE = "00000000-0000-4000-8000-000000000010"


def record(**changes):
    value = {
        "ecosystem": "apk",
        "namespace": "alpine",
        "name": "openssl",
        "version": "3.1.4",
        "purl": "pkg:apk/alpine/openssl@3.1.4",
        "location": "/lib/libssl.so",
        "observed_at": "2026-12-06T00:00:01Z",
        "provenance": {
            "source_identity_id": SOURCE,
            "acquisition_event_id": ACQUISITION,
            "snapshot_identity_id": SNAPSHOT,
            "content_identity_id": CONTENT,
            "locator": {"kind": "json_pointer", "value": "/packages/0"},
        },
        "evidence_references": [EVIDENCE],
    }
    value.update(changes)
    return value


class ComponentIdentityAdapterTests(unittest.TestCase):
    def test_provider_spec_allows_ten_second_resource_timeout(self):
        self.assertEqual(10, COMPONENT_IDENTITY_PROVIDER_SPEC.timeout_seconds)

    def test_identity_key_is_deterministic_but_proposals_stay_isolated(self):
        left = ComponentIdentityAdapter().adapt([record(), record()], attempt_id=ATTEMPT)
        right = ComponentIdentityAdapter().adapt(
            [{"purl": "pkg:apk/alpine/openssl@3.1.4", "name": "openssl", "version": "3.1.4", "location": "/lib/libssl.so", "provenance": record()["provenance"], "evidence_references": [EVIDENCE], "observed_at": record()["observed_at"]}],
            attempt_id=ATTEMPT,
        )
        self.assertEqual(left.identities[0].identity_key, right.identities[0].identity_key)
        self.assertEqual(left.identities[0].subject_proposal["subject_kind"], "component")
        self.assertEqual(left.identities[0].subject_proposal["discovery_ref"], right.identities[0].subject_proposal["discovery_ref"])
        self.assertNotEqual(left.identities[0].subject_proposal["discovery_ref"], left.identities[2].subject_proposal["discovery_ref"])
        self.assertNotEqual(left.observations[0]["observation_key"], left.observations[6]["observation_key"])
        self.assertEqual(4, len(left.identities))

    def test_conflicts_and_invalid_purls_are_rejected(self):
        with self.assertRaises(ComponentFieldConflictError):
            ComponentIdentityAdapter().adapt([record(name="libressl")], attempt_id=ATTEMPT)
        with self.assertRaises(InvalidPurlError):
            ComponentIdentityAdapter().adapt([record(purl="not-a-purl")], attempt_id=ATTEMPT)
        with self.assertRaises(ComponentFieldConflictError):
            ComponentIdentityAdapter().adapt([record(identity={"name": "libressl"})], attempt_id=ATTEMPT)

    def test_ecosystem_aliases_match_purl_type_and_real_conflicts_still_fail(self):
        debian = record(
            ecosystem="debian",
            namespace="debian",
            purl="pkg:deb/debian/openssl@3.1.4",
        )
        adaptation = ComponentIdentityAdapter().adapt([debian], attempt_id=ATTEMPT)
        self.assertEqual("debian", adaptation.identities[0].material["ecosystem"])
        dpkg = record(
            ecosystem="dpkg",
            namespace="debian",
            purl="pkg:deb/debian/openssl@3.1.4",
        )
        self.assertEqual(
            "debian",
            ComponentIdentityAdapter().adapt([dpkg], attempt_id=ATTEMPT).identities[0].material["ecosystem"],
        )
        with self.assertRaises(ComponentFieldConflictError):
            ComponentIdentityAdapter().adapt(
                [record(ecosystem="rpm", namespace="debian", purl="pkg:deb/debian/openssl@3.1.4")],
                attempt_id=ATTEMPT,
            )

    def test_unsupported_predicates_and_foreign_attempts_are_rejected(self):
        with self.assertRaises(UnsupportedPredicateError):
            ComponentIdentityAdapter().adapt([record()], requested_predicates=("package.manager",), attempt_id=ATTEMPT)
        with self.assertRaises(OriginAttemptMismatchError):
            ComponentIdentityAdapter().adapt([record(origin_attempt_id="00000000-0000-4000-8000-000000000014")], attempt_id=ATTEMPT)

    def test_provider_result_is_schema_shaped_and_preserves_provenance(self):
        work_package = ProviderWorkPackage(
            request_id=REQUEST,
            task_id=TASK,
            attempt_id=ATTEMPT,
            provider_id="component-identity",
            inputs={"components": [record()]},
            requested_predicates=COMPONENT_IDENTITY_PROVIDER_SPEC.supported_predicates,
            limits=ResourceLimits(max_candidates=1, max_candidate_expansions=1, max_provider_timeout_seconds=5),
            timeout_seconds=1,
        )
        result = ComponentIdentityProvider().collect(None, work_package).to_record()
        normalized = normalize_provider_result(
            result,
            work_package=work_package,
            specification=COMPONENT_IDENTITY_PROVIDER_SPEC,
            attempt={"task_id": TASK, "attempt_id": ATTEMPT, "state": "COLLECTED", "fact_publication": "ACCEPTED"},
        )
        observation = normalized["output"]["observations"][0]
        self.assertEqual(ATTEMPT, observation["origin_attempt_id"])
        self.assertEqual(SOURCE, observation["provenance"]["source_identity_id"])
        self.assertEqual("/packages/0", observation["provenance"]["locator"]["value"])
        self.assertEqual("observation", observation["observation_key"]["key_type"])

    def test_ids_are_deterministic_for_the_same_work_package(self):
        work_package = ProviderWorkPackage(
            request_id=REQUEST,
            task_id=TASK,
            attempt_id=ATTEMPT,
            provider_id="component-identity",
            inputs={"components": [record()]},
            requested_predicates=COMPONENT_IDENTITY_PROVIDER_SPEC.supported_predicates,
            limits=ResourceLimits(max_candidates=1, max_candidate_expansions=1, max_provider_timeout_seconds=5),
            timeout_seconds=1,
        )
        provider = ComponentIdentityProvider()
        first = provider.collect(None, work_package).to_record()
        second = provider.collect(None, work_package).to_record()
        self.assertEqual(first, second)
        validate_uuid_v4(first["provider_result_id"], field="provider_result_id")
        self.assertEqual(first["provider_result_id"], second["provider_result_id"])
        self.assertEqual(
            [item["observation_id"] for item in first["output"]["observations"]],
            [item["observation_id"] for item in second["output"]["observations"]],
        )
        for item in first["output"]["observations"]:
            validate_uuid_v4(item["observation_id"], field="observation_id")
        self.assertEqual(
            [item["subject_proposal"]["discovery_ref"] for item in first["output"]["observations"]],
            [item["subject_proposal"]["discovery_ref"] for item in second["output"]["observations"]],
        )

    def test_unbounded_sequences_and_resource_limits_are_rejected_before_iteration(self):
        with self.assertRaises(ValueError):
            records_from_inputs({"components": (item for item in [record()])})
        work_package = ProviderWorkPackage(
            request_id=REQUEST,
            task_id=TASK,
            attempt_id=ATTEMPT,
            provider_id="component-identity",
            inputs={"components": [record(), record(location="/lib/libcrypto.so")]},
            requested_predicates=COMPONENT_IDENTITY_PROVIDER_SPEC.supported_predicates,
            limits=ResourceLimits(max_candidates=1, max_candidate_expansions=2, max_provider_timeout_seconds=5),
            timeout_seconds=1,
        )
        with self.assertRaises(ResourceLimitExceededError):
            ComponentIdentityProvider().collect(None, work_package)

        work_package = ProviderWorkPackage(
            request_id=REQUEST,
            task_id=TASK,
            attempt_id=ATTEMPT,
            provider_id="component-identity",
            inputs={"components": [record()]},
            requested_predicates=COMPONENT_IDENTITY_PROVIDER_SPEC.supported_predicates,
            limits=ResourceLimits(max_candidates=1, max_candidate_expansions=1, max_provider_timeout_seconds=5),
            timeout_seconds=1,
        )
        with self.assertRaises(ResourceLimitExceededError):
            ComponentIdentityAdapter().adapt(
                [record()],
                requested_predicates=COMPONENT_IDENTITY_PROVIDER_SPEC.supported_predicates,
                attempt_id=ATTEMPT,
                max_observations=5,
            )


if __name__ == "__main__":
    unittest.main()
