import copy
import unittest

from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits, run_provider
from standalone_evidence_collector.providers.adapters.build_context import (
    BUILD_CONTEXT_PROVIDER_SPEC,
    BuildContextAdapter,
    BuildContextProvider,
    BuildContextValidationError,
    SUPPORTED_PREDICATES,
)


REQUEST = "00000000-0000-4000-8000-000000000001"
TASK = "00000000-0000-4000-8000-000000000012"
ATTEMPT = "00000000-0000-4000-8000-000000000013"
SOURCE = "00000000-0000-4000-8000-000000000006"
ACQUISITION = "00000000-0000-4000-8000-000000000007"
SNAPSHOT = "00000000-0000-4000-8000-000000000009"
CONTENT = "00000000-0000-4000-8000-000000000008"
EVIDENCE = "00000000-0000-4000-8000-000000000010"


def provenance(locator):
    return {
        "source_identity_id": SOURCE,
        "acquisition_event_id": ACQUISITION,
        "snapshot_identity_id": SNAPSHOT,
        "content_identity_id": CONTENT,
        "locator": locator,
    }


def record(**changes):
    value = {
        "provenance": provenance({"kind": "file_path", "value": "context/Dockerfile"}),
        "evidence_reference_ids": [EVIDENCE],
        "observed_at": "2026-12-06T00:00:01Z",
    }
    value.update(changes)
    return value


def inputs():
    return {
        "dockerfile_records": [record(path="Dockerfile")],
        "build_stage_records": [record(stage="builder", from_image="python:3.12", command="python -m build")],
        "build_result_records": [record(stage="builder", result="success")],
        "dependency_declaration_records": [
            record(ecosystem="pypi", name="requests", version="2.32.3", location="pyproject.toml")
        ],
        "base_image_lineage_records": [
            record(image_reference="python:3.12", image_digest="sha256:" + "a" * 64)
        ],
    }


def package(value=None, *, predicates=SUPPORTED_PREDICATES, limits=None):
    return ProviderWorkPackage(
        request_id=REQUEST,
        task_id=TASK,
        attempt_id=ATTEMPT,
        provider_id="build-context",
        inputs=value or inputs(),
        requested_predicates=predicates,
        limits=limits or ResourceLimits(
            max_candidates=20,
            max_candidate_expansions=20,
            max_snapshot_bytes=100_000,
            max_provider_timeout_seconds=5,
        ),
        timeout_seconds=1,
    )


def attempt():
    return {"task_id": TASK, "attempt_id": ATTEMPT, "state": "COLLECTED", "fact_publication": "ACCEPTED"}


class BuildContextProviderTests(unittest.TestCase):
    def test_valid_explicit_records_are_normalized_and_deterministic(self):
        first = run_provider(BUILD_CONTEXT_PROVIDER_SPEC, ProviderContext(object(), object(), allowed_operations=set(), limits=package().limits), package(), attempt=attempt())
        second = run_provider(BUILD_CONTEXT_PROVIDER_SPEC, ProviderContext(object(), object(), allowed_operations=set(), limits=package().limits), package(), attempt=attempt())
        self.assertEqual(first, second)
        self.assertEqual("COLLECTED", first["status"])
        self.assertEqual({"execution_performed": False}, {"execution_performed": first["collection_metadata"]["execution_performed"]})
        self.assertEqual(set(SUPPORTED_PREDICATES), {item["predicate"] for item in first["output"]["observations"]})
        self.assertTrue(all(item["origin_attempt_id"] == ATTEMPT for item in first["output"]["observations"]))
        self.assertEqual([SNAPSHOT], first["raw_snapshot_ids"])

    def test_build_declaration_result_and_lineage_stay_distinct(self):
        result = BuildContextProvider().collect(None, package())
        observations = result.to_record()["output"]["observations"]
        by_predicate = {item["predicate"]: item for item in observations}
        self.assertEqual("python -m build", by_predicate["build.command"]["value"]["value"])
        self.assertEqual("success", by_predicate["build.result"]["value"]["value"])
        self.assertNotIn("build.command", {item["predicate"] for item in observations if item["subject_proposal"]["subject_kind"] == "target"})
        self.assertEqual("digest", by_predicate["target.image.digest"]["value"]["value_type"])

    def test_dependency_declaration_maps_manifest_location_to_source_path_with_lineage(self):
        result = BuildContextProvider().collect(None, package(predicates=("source.path",)))
        observation = result.to_record()["output"]["observations"][0]
        self.assertEqual("source.path", observation["predicate"])
        self.assertEqual("pyproject.toml", observation["value"]["value"])
        self.assertEqual(provenance({"kind": "file_path", "value": "context/Dockerfile"}), observation["provenance"])
        self.assertEqual([EVIDENCE], observation["evidence_references"])

    def test_missing_value_is_unknown_warning_not_negative_observation(self):
        value = inputs()
        value["build_result_records"][0].pop("result")
        result = BuildContextProvider().collect(None, package(value))
        record = result.to_record()
        self.assertEqual("PARTIAL", record["status"])
        self.assertNotIn("build.result", {item["predicate"] for item in record["output"]["observations"]})
        self.assertEqual("UNKNOWN_VALUE", record["warnings"][0]["code"])

    def test_invalid_path_digest_and_unsupported_predicate_are_rejected(self):
        invalid_path = inputs()
        invalid_path["dockerfile_records"][0]["path"] = "../Dockerfile"
        self.assertEqual("SCHEMA_FAILED", BuildContextProvider().collect(None, package(invalid_path)).to_record()["errors"][0]["code"])

        invalid_digest = inputs()
        invalid_digest["base_image_lineage_records"][0]["image_digest"] = "sha256:not-a-digest"
        self.assertEqual("SCHEMA_FAILED", BuildContextProvider().collect(None, package(invalid_digest)).to_record()["errors"][0]["code"])

        unsupported = BuildContextProvider().collect(None, package(predicates=("command.execute",))).to_record()
        self.assertEqual("SCHEMA_FAILED", unsupported["errors"][0]["code"])

    def test_limits_are_checked_before_context_consumption(self):
        limits = ResourceLimits(max_candidates=1, max_candidate_expansions=20, max_snapshot_bytes=100_000, max_provider_timeout_seconds=5)
        result = BuildContextProvider().collect(None, package(limits=limits)).to_record()
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])
        self.assertEqual([], result["output"]["observations"])

    def test_no_filesystem_or_process_access_is_needed(self):
        value = inputs()
        value["dockerfile_records"][0]["path"] = "missing-but-declared/Dockerfile"
        result = BuildContextProvider().collect(None, package(value)).to_record()
        self.assertEqual("COLLECTED", result["status"])

    def test_input_is_bounded_and_not_mutated(self):
        value = inputs()
        original = copy.deepcopy(value)
        BuildContextAdapter().adapt(value, requested_predicates=("dockerfile.path",), task_id=TASK, attempt_id=ATTEMPT, limits=package().limits)
        self.assertEqual(original, value)
        with self.assertRaises(BuildContextValidationError):
            BuildContextAdapter().adapt({"dockerfile_records": (item for item in value["dockerfile_records"])}, requested_predicates=("dockerfile.path",), task_id=TASK, attempt_id=ATTEMPT, limits=package().limits)


if __name__ == "__main__":
    unittest.main()
