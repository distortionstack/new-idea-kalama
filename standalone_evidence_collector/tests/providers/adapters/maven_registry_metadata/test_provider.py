import json
from pathlib import Path
import unittest

from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderWorkPackage,
    ResourceLimitExceededError,
    ResourceLimits,
    run_provider,
)
from standalone_evidence_collector.providers.adapters.maven_registry_metadata import (
    MAVEN_REGISTRY_METADATA_PROVIDER,
    MAVEN_REGISTRY_METADATA_PROVIDER_ID,
    MAVEN_REGISTRY_METADATA_PROVIDER_VERSION,
    SUPPORTED_PREDICATES,
    MavenRegistryMetadataInputError,
)


ROOT = Path(__file__).parents[5]
REQUEST_ID = "00000000-0000-4000-8000-000000000201"
TASK_ID = "00000000-0000-4000-8000-000000000202"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000203"
COMPONENT_ID = "00000000-0000-4000-8000-000000000204"
SOURCE_ID = "00000000-0000-4000-8000-000000000205"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000206"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000207"
CONTENT_ID = "00000000-0000-4000-8000-000000000208"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000209"


class MavenRegistryMetadataTests(unittest.TestCase):
    def setUp(self):
        self.context = ProviderContext(
            object(),
            object(),
            allowed_operations=set(),
            limits=ResourceLimits(
                max_candidates=10,
                max_candidate_expansions=10,
                max_snapshot_bytes=10_000_000,
                max_provider_timeout_seconds=5,
            ),
        )
        self.package = self._package(self._records())

    def _package(self, records, *, predicates=SUPPORTED_PREDICATES, limits=None, **inputs):
        return ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id=MAVEN_REGISTRY_METADATA_PROVIDER_ID,
            inputs={"metadata_records": records, **inputs},
            requested_predicates=predicates,
            allowed_operations=frozenset(),
            limits=limits or ResourceLimits(
                max_candidates=2,
                max_candidate_expansions=2,
                max_snapshot_bytes=10_000_000,
                max_provider_timeout_seconds=5,
            ),
            timeout_seconds=1,
        )

    def _records(self):
        fixture = json.loads(
            (ROOT / "research" / "resource-discovery-benchmark" / "raw" / "maven-struts-rest-2.5.13.json").read_text()
        )
        resources = {item["type"]: item for item in fixture["resources"]}
        repository_url = resources["package-metadata"]["url"].split("/org/", 1)[0]
        return [
            {
                "component_ref": COMPONENT_ID,
                "repository": {
                    "url": repository_url,
                    "distribution": fixture["parsed"]["type"],
                    "channel": "release",
                },
                "version_metadata": {
                    "available_version": fixture["parsed"]["version"],
                    "artifact_url": resources["binary-artifact"]["url"],
                },
                "candidate_availability": {"version_available": True, "package_available": True},
                "observed_at": "2026-12-06T00:00:01Z",
                "provenance": {
                    "source_identity_id": SOURCE_ID,
                    "acquisition_event_id": ACQUISITION_ID,
                    "snapshot_identity_id": SNAPSHOT_ID,
                    "content_identity_id": CONTENT_ID,
                    "locator": {"kind": "provider_record", "value": fixture["id"]},
                },
                "evidence_reference_ids": [EVIDENCE_ID],
            }
        ]

    def _attempt(self):
        return {
            "task_id": TASK_ID,
            "attempt_id": ATTEMPT_ID,
            "state": "COLLECTED",
            "fact_publication": "ACCEPTED",
        }

    def test_spec_is_deterministic_v010_and_only_declares_registered_predicates(self):
        first = MAVEN_REGISTRY_METADATA_PROVIDER
        second = MAVEN_REGISTRY_METADATA_PROVIDER
        self.assertEqual(first, second)
        self.assertEqual("0.1.0", MAVEN_REGISTRY_METADATA_PROVIDER_VERSION)
        self.assertEqual(SUPPORTED_PREDICATES, first.supported_predicates)
        self.assertEqual(frozenset(), first.allowed_operations)

    def test_local_metadata_emits_provenanced_observations_and_normalizes(self):
        result = run_provider(MAVEN_REGISTRY_METADATA_PROVIDER, self.context, self.package, attempt=self._attempt())

        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual(set(SUPPORTED_PREDICATES), {item["predicate"] for item in result["output"]["observations"]})
        self.assertEqual([SNAPSHOT_ID], result["raw_snapshot_ids"])
        for observation in result["output"]["observations"]:
            self.assertEqual(COMPONENT_ID, observation["subject_ref"])
            self.assertEqual(ATTEMPT_ID, observation["origin_attempt_id"])
            self.assertEqual([EVIDENCE_ID], observation["evidence_references"])
            self.assertEqual(SNAPSHOT_ID, observation["provenance"]["snapshot_identity_id"])
        self.assertEqual(
            "version",
            next(
                item["value"]["value_type"]
                for item in result["output"]["observations"]
                if item["predicate"] == "package.available_version"
            ),
        )

    def test_explicit_false_is_negative_evidence_but_missing_fields_are_warnings(self):
        record = self._records()[0]
        record["candidate_availability"]["version_available"] = False
        record["candidate_availability"].pop("package_available")
        result = MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(
            self.context,
            self._package([record]),
        ).to_record()

        values = {item["predicate"]: item["value"]["value"] for item in result["output"]["observations"]}
        self.assertEqual("false", values["repository.version_available"])
        self.assertNotIn("repository.package_available", values)
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual("UNKNOWN_VALUE", result["warnings"][0]["code"])

    def test_linkage_provenance_locator_and_predicate_errors_are_rejected(self):
        bad = self._records()[0]
        bad["attempt_id"] = "00000000-0000-4000-8000-000000000210"
        with self.assertRaises(MavenRegistryMetadataInputError):
            MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(self.context, self._package([bad]))

        bad = self._records()[0]
        bad["provenance"]["snapshot_identity_id"] = "not-a-uuid"
        with self.assertRaises(MavenRegistryMetadataInputError):
            MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(self.context, self._package([bad]))

        bad = self._records()[0]
        bad["provenance"]["locator"] = {"kind": "line_range", "value": "record", "start": 1}
        with self.assertRaises(MavenRegistryMetadataInputError):
            MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(self.context, self._package([bad]))

        with self.assertRaises(MavenRegistryMetadataInputError):
            MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(
                self.context,
                self._package(self._records(), predicates=("component.name",)),
            )

    def test_record_and_supplied_snapshot_limits_are_enforced(self):
        with self.assertRaises(ResourceLimitExceededError):
            MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(
                self.context,
                self._package(
                    self._records(),
                    limits=ResourceLimits(max_candidates=0, max_candidate_expansions=0, max_provider_timeout_seconds=5),
                ),
            )

        with self.assertRaises(ResourceLimitExceededError):
            MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(
                self.context,
                self._package(self._records(), resource_usage={"snapshot_bytes": 10_001_000}),
            )

    def test_provider_result_ids_are_deterministic_for_repeated_fixture_replay(self):
        first = MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(self.context, self.package).to_record()
        second_context = ProviderContext(
            object(),
            object(),
            allowed_operations=set(),
            limits=ResourceLimits(
                max_candidates=10,
                max_candidate_expansions=10,
                max_snapshot_bytes=10_000_000,
                max_provider_timeout_seconds=5,
            ),
        )
        second = MAVEN_REGISTRY_METADATA_PROVIDER.provider.collect(second_context, self.package).to_record()
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()

