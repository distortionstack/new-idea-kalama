import copy
import unittest

from standalone_evidence_collector.identity import IdentityRegistry
from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits, run_provider
from standalone_evidence_collector.providers.adapters.image_binding import (
    IMAGE_BINDING_PROVIDER_ID,
    LOCAL_IMAGE_ID,
    REGISTRY_INDEX_DIGEST,
    REGISTRY_MANIFEST_DIGEST,
    TRIVY_ARTIFACT_ID,
    image_binding_specification,
)
from standalone_evidence_collector.validation.identifiers import is_uuid_v4


REQUEST_ID = "00000000-0000-4000-8000-000000000001"
TASK_ID = "00000000-0000-4000-8000-000000000012"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000013"
SOURCE_ID = "00000000-0000-4000-8000-000000000006"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000007"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000009"
CONTENT_ID = "00000000-0000-4000-8000-000000000008"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000010"
RAW_SNAPSHOT_ID = "00000000-0000-4000-8000-000000000011"
DIGEST = "sha256:" + "a" * 64


class EmptyStorage:
    pass


def observation(predicate, value, locator):
    return {
        "predicate": predicate,
        "value": {"value_type": "string", "value": value} if predicate.endswith("reference") else value,
        "observed_at": "2026-12-06T00:00:01Z",
        "provenance": {
            "source_identity_id": SOURCE_ID,
            "acquisition_event_id": ACQUISITION_ID,
            "snapshot_identity_id": SNAPSHOT_ID,
            "content_identity_id": CONTENT_ID,
            "locator": {"kind": "json_pointer", "value": locator},
        },
        "evidence_references": [EVIDENCE_ID],
    }


def digest_observation(locator="/ArtifactName", *, digest="a" * 64, identity_kind=None):
    item = {
        "predicate": "target.image.digest",
        "value": {"value_type": "digest", "value": {"algorithm": "sha256", "encoding": "hex", "value": digest}},
        "observed_at": "2026-12-06T00:00:01Z",
        "provenance": {
            "source_identity_id": SOURCE_ID,
            "acquisition_event_id": ACQUISITION_ID,
            "snapshot_identity_id": SNAPSHOT_ID,
            "content_identity_id": CONTENT_ID,
            "locator": {"kind": "json_pointer", "value": locator},
        },
        "evidence_references": [EVIDENCE_ID],
    }
    if identity_kind is not None:
        item["identity_kind"] = identity_kind
    return item


def package(*, limits=None, **inputs):
    limits = limits or ResourceLimits(max_candidates=2, max_provider_timeout_seconds=1)
    return ProviderWorkPackage(
        request_id=REQUEST_ID,
        task_id=TASK_ID,
        attempt_id=ATTEMPT_ID,
        provider_id=IMAGE_BINDING_PROVIDER_ID,
        inputs=inputs,
        requested_predicates=("target.image.reference", "target.image.digest"),
        allowed_operations=frozenset({"identity.subject", "identity.records"}),
        limits=limits,
        timeout_seconds=1,
    )


def context(registry):
    return ProviderContext(
        registry,
        EmptyStorage(),
        allowed_operations={"identity.subject", "identity.records"},
        limits=ResourceLimits(max_candidates=2, max_provider_timeout_seconds=1),
    )


def attempt():
    return {"attempt_id": ATTEMPT_ID, "task_id": TASK_ID, "state": "COLLECTED", "fact_publication": "ACCEPTED"}


class ImageBindingProviderTests(unittest.TestCase):
    def test_provider_spec_allows_ten_second_resource_timeout(self):
        self.assertEqual(10, image_binding_specification().timeout_seconds)

    def test_reference_and_digest_bind_to_existing_target_and_preserve_provenance(self):
        registry = IdentityRegistry()
        target = registry.register_subject("target", {"reference": "alpine:3.19"})
        work = package(
            target_subject_id=target["subject_id"],
            raw_snapshot_ids=[RAW_SNAPSHOT_ID],
            observations=[
                observation("target.image.reference", "alpine:3.19", "/ArtifactName"),
                digest_observation(),
            ],
        )
        result = run_provider(image_binding_specification(), context(registry), work, attempt=attempt())
        replay = run_provider(image_binding_specification(), context(registry), work, attempt=attempt())
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual(result["provider_result_id"], replay["provider_result_id"])
        output = result["output"]["observations"]
        self.assertEqual(
            [item["observation_id"] for item in output],
            [item["observation_id"] for item in replay["output"]["observations"]],
        )
        self.assertTrue(all(is_uuid_v4(item["observation_id"]) for item in output))
        self.assertEqual({"target.image.reference", "target.image.digest"}, {item["predicate"] for item in output})
        self.assertTrue(all(item["subject_ref"] == target["subject_id"] for item in output))
        self.assertEqual(RAW_SNAPSHOT_ID, result["raw_snapshot_ids"][0])
        self.assertEqual("/ArtifactName", output[0]["provenance"]["locator"]["value"])
        self.assertEqual(SNAPSHOT_ID, output[1]["provenance"]["snapshot_identity_id"])

    def test_unknown_explicit_target_is_typed_error(self):
        registry = IdentityRegistry()
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                target_subject_id="00000000-0000-4000-8000-000000000099",
                observations=[observation("target.image.reference", "alpine:3.19", "/ArtifactName")],
            ),
            attempt=attempt(),
        )
        replay = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                target_subject_id="00000000-0000-4000-8000-000000000099",
                observations=[observation("target.image.reference", "alpine:3.19", "/ArtifactName")],
            ),
            attempt=attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual(result["provider_result_id"], replay["provider_result_id"])
        self.assertEqual(result["errors"][0]["error_id"], replay["errors"][0]["error_id"])
        self.assertTrue(is_uuid_v4(result["provider_result_id"]))
        self.assertTrue(is_uuid_v4(result["errors"][0]["error_id"]))
        self.assertEqual("IDENTITY_MISMATCH", result["errors"][0]["code"])
        self.assertEqual("UNKNOWN_TARGET", result["errors"][0]["details"]["binding_error"])

    def test_conflicting_digest_is_rejected(self):
        registry = IdentityRegistry()
        target = registry.register_subject("target", {"reference": "alpine:3.19"})
        other = digest_observation("/RepoDigests/1")
        other["value"]["value"]["value"] = "b" * 64
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                target_subject_id=target["subject_id"],
                observations=[digest_observation(), other],
            ),
            attempt=attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("CONFLICTING_DIGEST", result["errors"][0]["details"]["binding_error"])

    def test_matching_identity_kind_binds_without_cross_kind_comparison(self):
        registry = IdentityRegistry()
        target = registry.register_subject(
            "target",
            {"reference": "alpine:3.19", "local_image_id": DIGEST},
        )
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                target_subject_id=target["subject_id"],
                observations=[
                    observation("target.image.reference", "alpine:3.19", "/ArtifactName"),
                    digest_observation(identity_kind=LOCAL_IMAGE_ID),
                ],
            ),
            attempt=attempt(),
        )
        self.assertEqual("COLLECTED", result["status"])
        self.assertTrue(all(item["subject_ref"] == target["subject_id"] for item in result["output"]["observations"]))

    def test_trivy_artifact_id_does_not_resolve_as_local_image_id(self):
        registry = IdentityRegistry()
        local = registry.register_subject("target", {"local_image_id": DIGEST})
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(observations=[digest_observation(identity_kind=TRIVY_ARTIFACT_ID)]),
            attempt=attempt(),
        )
        self.assertEqual("COLLECTED", result["status"])
        proposal = result["output"]["observations"][0]["subject_proposal"]
        self.assertNotEqual(local["subject_id"], proposal.get("subject_ref"))
        self.assertEqual(DIGEST, proposal["attributes"][TRIVY_ARTIFACT_ID])

    def test_manifest_and_index_digest_kinds_remain_distinct(self):
        registry = IdentityRegistry()
        target = registry.register_subject(
            "target",
            {"registry_index_digest": DIGEST},
        )
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                target_subject_id=target["subject_id"],
                observations=[
                    digest_observation(identity_kind=REGISTRY_MANIFEST_DIGEST),
                    digest_observation(identity_kind=REGISTRY_INDEX_DIGEST),
                ],
            ),
            attempt=attempt(),
        )
        self.assertEqual("COLLECTED", result["status"])

    def test_same_identity_kind_conflict_is_preserved(self):
        registry = IdentityRegistry()
        target = registry.register_subject(
            "target",
            {"registry_manifest_digest": DIGEST},
        )
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                target_subject_id=target["subject_id"],
                observations=[digest_observation(identity_kind=REGISTRY_MANIFEST_DIGEST, digest="b" * 64)],
            ),
            attempt=attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("CONFLICTING_DIGEST", result["errors"][0]["details"]["binding_error"])
        self.assertEqual(REGISTRY_MANIFEST_DIGEST, result["errors"][0]["details"]["identity_kind"])

    def test_new_image_subject_is_a_proposal_and_does_not_mutate_registry(self):
        registry = IdentityRegistry()
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                observations=[
                    observation("target.image.reference", "alpine:3.19", "/ArtifactName"),
                    digest_observation(),
                ],
            ),
            attempt=attempt(),
        )
        replay = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                observations=[
                    observation("target.image.reference", "alpine:3.19", "/ArtifactName"),
                    digest_observation(),
                ],
            ),
            attempt=attempt(),
        )
        self.assertEqual("COLLECTED", result["status"])
        observations = result["output"]["observations"]
        proposals = [item["subject_proposal"] for item in observations]
        self.assertEqual(2, len(proposals))
        self.assertEqual(1, len({item["discovery_ref"] for item in proposals}))
        self.assertEqual(proposals[0]["discovery_ref"], replay["output"]["observations"][0]["subject_proposal"]["discovery_ref"])
        self.assertTrue(is_uuid_v4(proposals[0]["discovery_ref"]))
        self.assertEqual(
            [item["observation_id"] for item in observations],
            [item["observation_id"] for item in replay["output"]["observations"]],
        )
        self.assertEqual([], registry.records()["subjects"])
        self.assertNotIn("subject_ref", observations[0])

    def test_malformed_provenance_is_typed_schema_error(self):
        registry = IdentityRegistry()
        item = observation("target.image.reference", "alpine:3.19", "/ArtifactName")
        item["provenance"] = copy.deepcopy(item["provenance"])
        del item["provenance"]["snapshot_identity_id"]
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(observations=[item]),
            attempt=attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("SCHEMA_FAILED", result["errors"][0]["code"])
        self.assertEqual("MALFORMED_PROVENANCE", result["errors"][0]["details"]["binding_error"])

    def test_observation_sequence_is_rejected_before_iteration_when_over_budget(self):
        registry = IdentityRegistry()
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                limits=ResourceLimits(max_candidates=1, max_provider_timeout_seconds=1),
                observations=[observation("target.image.reference", "alpine:3.19", "/ArtifactName"), "not-a-mapping"],
            ),
            attempt=attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("PROVIDER_FAILED", result["errors"][0]["code"])
        self.assertEqual("INPUT_LIMIT_EXCEEDED", result["errors"][0]["details"]["binding_error"])
        self.assertEqual(1, result["errors"][0]["details"]["limit"])

    def test_record_sequence_uses_the_same_bound_before_iteration(self):
        registry = IdentityRegistry()
        result = run_provider(
            image_binding_specification(),
            context(registry),
            package(
                limits=ResourceLimits(max_candidates=1, max_provider_timeout_seconds=1),
                records=[observation("target.image.reference", "alpine:3.19", "/ArtifactName"), "not-a-mapping"],
            ),
            attempt=attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("records", result["errors"][0]["details"]["field"])


if __name__ == "__main__":
    unittest.main()
