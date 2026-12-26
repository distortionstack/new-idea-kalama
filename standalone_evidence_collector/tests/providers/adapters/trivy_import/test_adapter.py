import json
from copy import deepcopy
from pathlib import Path
import unittest
from unittest.mock import patch

from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderWorkPackage,
    ResourceLimits,
    StaticProviderRegistry,
    run_provider,
)
from standalone_evidence_collector.providers.adapters.trivy_import import create_provider_spec


IDS = {
    "request_id": "00000000-0000-4000-8000-000000000001",
    "task_id": "00000000-0000-4000-8000-000000000012",
    "attempt_id": "00000000-0000-4000-8000-000000000013",
    "source_identity_id": "00000000-0000-4000-8000-000000000006",
    "acquisition_event_id": "00000000-0000-4000-8000-000000000007",
    "snapshot_identity_id": "00000000-0000-4000-8000-000000000009",
    "content_identity_id": "00000000-0000-4000-8000-000000000008",
    "evidence_reference_id": "00000000-0000-4000-8000-000000000010",
}
ROOT = Path(__file__).parent


class EmptyIdentity:
    pass


class EmptyStorage:
    pass


def work_package(document, *, predicates=("target.image.reference", "target.image.digest", "target.os.name", "target.os.version", "target.architecture", "component.name", "component.version", "vulnerability.id", "vulnerability.affected_range", "vulnerability.fixed_version", "package.installed_version"), limits=None, **inputs):
    return ProviderWorkPackage(
        request_id=IDS["request_id"],
        task_id=IDS["task_id"],
        attempt_id=IDS["attempt_id"],
        provider_id="trivy-import",
        inputs={
            "document": document,
            "provenance": {
                "source_identity_id": IDS["source_identity_id"],
                "acquisition_event_id": IDS["acquisition_event_id"],
                "snapshot_identity_id": IDS["snapshot_identity_id"],
                "content_identity_id": IDS["content_identity_id"],
                "evidence_reference_ids": [IDS["evidence_reference_id"]],
                "observed_at": "2026-12-06T00:00:01Z",
            },
            **inputs,
        },
        requested_predicates=predicates,
        limits=limits or ResourceLimits(
            max_candidates=100,
            max_candidate_expansions=100,
            max_snapshot_bytes=100_000,
            max_provider_timeout_seconds=1,
        ),
        timeout_seconds=1,
    )


def attempt():
    return {"attempt_id": IDS["attempt_id"], "task_id": IDS["task_id"], "state": "COLLECTED", "fact_publication": "ACCEPTED"}


class TrivyImportAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads((ROOT / "fixtures" / "valid.json").read_text(encoding="utf-8"))
        cls.spec = create_provider_spec()

    def run_adapter(self, package):
        context = ProviderContext(EmptyIdentity(), EmptyStorage(), allowed_operations=set(), limits=package.limits)
        return run_provider(self.spec, context, package, attempt=attempt())

    def test_valid_fixture_is_deterministic_and_normalized(self):
        package = work_package(self.document)
        first = self.run_adapter(package)
        second = self.run_adapter(package)
        self.assertEqual(first, second)
        self.assertEqual("COLLECTED", first["status"])
        self.assertGreaterEqual(len(first["output"]["observations"]), 10)
        observation = first["output"]["observations"][0]
        self.assertEqual(IDS["attempt_id"], observation["origin_attempt_id"])
        self.assertEqual("json_pointer", observation["provenance"]["locator"]["kind"])
        self.assertEqual([IDS["snapshot_identity_id"]], first["raw_snapshot_ids"])

    def test_provider_timeout_allows_configured_ten_second_import_budget(self):
        self.assertEqual(10, self.spec.timeout_seconds)

    def test_purl_namespace_is_not_replaced_by_package_name(self):
        result = self.run_adapter(work_package(
            self.document,
            predicates=("component.namespace",),
        ))
        values = {
            item["value"]["value"]
            for item in result["output"]["observations"]
            if item["predicate"] == "component.namespace"
        }
        self.assertIn("debian", values)
        self.assertNotIn("apache2", values)

    def test_java_type_and_coordinate_are_normalized_to_maven_identity(self):
        document = deepcopy(self.document)
        vulnerability = document["Results"][0]["Vulnerabilities"][0]
        document["Results"][0]["Type"] = "jar"
        vulnerability["PkgName"] = "org.apache.logging.log4j:log4j-core"
        vulnerability["PkgIdentifier"] = {"PURL": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
        result = self.run_adapter(work_package(document, predicates=("component.name", "component.ecosystem", "component.namespace")))
        self.assertEqual("COLLECTED", result["status"])
        observations = result["output"]["observations"]
        self.assertIn("log4j-core", {item["value"]["value"] for item in observations if item["predicate"] == "component.name"})
        self.assertIn("maven", {item["value"]["value"] for item in observations if item["predicate"] == "component.ecosystem"})
        self.assertIn("org.apache.logging.log4j", {item["value"]["value"] for item in observations if item["predicate"] == "component.namespace"})

    def test_local_factory_does_not_register_globally(self):
        registry = StaticProviderRegistry([self.spec])
        self.assertIs(registry.get("trivy-import"), self.spec)
        self.assertEqual(("trivy-import",), tuple(item.provider_id for item in registry.specifications()))

    def test_bytes_input_and_no_network_or_path_access(self):
        raw = json.dumps(self.document, sort_keys=True).encode("utf-8")
        with patch("socket.socket", side_effect=AssertionError("network access is forbidden")):
            result = self.run_adapter(work_package(raw))
        self.assertEqual("COLLECTED", result["status"])

    def test_unsupported_predicate_is_rejected(self):
        result = self.run_adapter(work_package(self.document, predicates=("repository.url",)))
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("UNSUPPORTED_TASK", result["errors"][0]["code"])

    def test_malformed_json_and_schema_are_rejected(self):
        malformed = self.run_adapter(work_package(b"{not-json"))
        self.assertEqual("PARSE_FAILED", malformed["errors"][0]["code"])
        wrong_shape = dict(self.document, Results={})
        schema = self.run_adapter(work_package(wrong_shape))
        self.assertEqual("SCHEMA_FAILED", schema["errors"][0]["code"])

    def test_missing_linkage_or_provenance_is_rejected(self):
        package = work_package(self.document)
        package = ProviderWorkPackage(
            request_id=package.request_id,
            task_id=package.task_id,
            attempt_id=package.attempt_id,
            provider_id=package.provider_id,
            inputs={"document": self.document},
            requested_predicates=package.requested_predicates,
            limits=package.limits,
            timeout_seconds=1,
        )
        result = self.run_adapter(package)
        self.assertEqual("INVALID_REQUEST", result["errors"][0]["code"])
        self.assertEqual([], result["output"]["observations"])

    def test_snapshot_and_download_limits_are_enforced(self):
        raw = json.dumps(self.document).encode("utf-8")
        small = ResourceLimits(max_snapshot_bytes=len(raw) - 1, max_provider_timeout_seconds=1)
        result = self.run_adapter(work_package(raw, limits=small))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])
        download_limits = ResourceLimits(max_snapshot_bytes=len(raw) + 1, max_download_bytes=len(raw) - 1, max_provider_timeout_seconds=1)
        result = self.run_adapter(work_package(raw, limits=download_limits, input_transport="download"))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])
        local_limits = ResourceLimits(max_candidates=100, max_candidate_expansions=100,
                                      max_snapshot_bytes=len(raw) + 1, max_download_bytes=len(raw) - 1,
                                      max_provider_timeout_seconds=1)
        local = self.run_adapter(work_package(raw, limits=local_limits, input_transport="file_path"))
        self.assertEqual([], local["errors"])

    def test_snapshot_limit_is_checked_before_json_parse(self):
        raw = b"{" + b"x" * 100
        package = work_package(raw, limits=ResourceLimits(max_snapshot_bytes=4, max_provider_timeout_seconds=1))
        with patch(
            "standalone_evidence_collector.providers.adapters.trivy_import.adapter.json.loads",
            side_effect=AssertionError("JSON parse must not run for oversized input"),
        ):
            result = self.run_adapter(package)
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

    def test_results_candidates_and_expansions_are_bounded(self):
        too_many_results = deepcopy(self.document)
        too_many_results["Results"] = [deepcopy(self.document["Results"][0]), deepcopy(self.document["Results"][0])]
        result_limit = ResourceLimits(max_candidates=10, max_candidate_expansions=1, max_snapshot_bytes=100_000, max_provider_timeout_seconds=1)
        result = self.run_adapter(work_package(too_many_results, limits=result_limit))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

        too_many_candidates = deepcopy(self.document)
        first = too_many_candidates["Results"][0]["Vulnerabilities"][0]
        second = deepcopy(first)
        second.update({"VulnerabilityID": "CVE-2024-0002", "PkgName": "curl", "InstalledVersion": "8.5.0"})
        too_many_candidates["Results"][0]["Vulnerabilities"].append(second)
        candidate_limit = ResourceLimits(max_candidates=1, max_candidate_expansions=10, max_snapshot_bytes=100_000, max_provider_timeout_seconds=1)
        result = self.run_adapter(work_package(too_many_candidates, limits=candidate_limit))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

    def test_generated_identifiers_do_not_depend_on_observation_timestamp(self):
        first_package = work_package(self.document)
        second_package = work_package(self.document)
        second_inputs = dict(second_package.inputs)
        second_inputs["provenance"] = dict(second_inputs["provenance"], observed_at="2027-01-01T00:00:00Z")
        second_package = ProviderWorkPackage(
            request_id=second_package.request_id,
            task_id=second_package.task_id,
            attempt_id=second_package.attempt_id,
            provider_id=second_package.provider_id,
            inputs=second_inputs,
            requested_predicates=second_package.requested_predicates,
            limits=second_package.limits,
            timeout_seconds=second_package.timeout_seconds,
        )
        first = self.run_adapter(first_package)
        second = self.run_adapter(second_package)
        self.assertEqual(first["provider_result_id"], second["provider_result_id"])
        first_observations = first["output"]["observations"]
        second_observations = second["output"]["observations"]
        self.assertEqual([item["observation_id"] for item in first_observations], [item["observation_id"] for item in second_observations])
        self.assertEqual([item["observation_key"] for item in first_observations], [item["observation_key"] for item in second_observations])
        self.assertEqual(
            [item["subject_proposal"]["discovery_ref"] for item in first_observations],
            [item["subject_proposal"]["discovery_ref"] for item in second_observations],
        )

        first_error_package = work_package(b"{not-json")
        second_error_inputs = dict(first_error_package.inputs)
        second_error_inputs["provenance"] = dict(second_error_inputs["provenance"], observed_at="2027-01-01T00:00:00Z")
        second_error_package = ProviderWorkPackage(
            request_id=first_error_package.request_id,
            task_id=first_error_package.task_id,
            attempt_id=first_error_package.attempt_id,
            provider_id=first_error_package.provider_id,
            inputs=second_error_inputs,
            requested_predicates=first_error_package.requested_predicates,
            limits=first_error_package.limits,
            timeout_seconds=first_error_package.timeout_seconds,
        )
        first_error = self.run_adapter(first_error_package)
        second_error = self.run_adapter(second_error_package)
        self.assertEqual(first_error["provider_result_id"], second_error["provider_result_id"])
        self.assertEqual(first_error["errors"][0]["error_id"], second_error["errors"][0]["error_id"])

    def test_embedded_patch_or_executable_content_is_rejected(self):
        dangerous = dict(self.document, Patch="--- a/file\n+++ b/file")
        result = self.run_adapter(work_package(dangerous))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

    def test_unselected_vulnerability_description_does_not_block_scoped_import(self):
        scoped = deepcopy(self.document)
        unrelated = deepcopy(scoped["Results"][0]["Vulnerabilities"][0])
        unrelated["VulnerabilityID"] = "CVE-2024-9999"
        unrelated["Description"] = "Example content: #!/bin/sh"
        scoped["Results"][0]["Vulnerabilities"].append(unrelated)
        result = self.run_adapter(work_package(scoped, finding_selection=["CVE-2024-0001"]))
        self.assertEqual("COLLECTED", result["status"])
        ids = {item["value"]["value"] for item in result["output"]["observations"] if item["predicate"] == "vulnerability.id"}
        self.assertEqual({"CVE-2024-0001"}, ids)

    def test_selected_vulnerability_description_still_rejects_executable_content(self):
        dangerous = deepcopy(self.document)
        dangerous["Results"][0]["Vulnerabilities"][0]["Description"] = "Example content: #!/bin/sh"
        result = self.run_adapter(work_package(dangerous, finding_selection=["CVE-2024-0001"]))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

    def test_explicit_package_selector_imports_only_target_and_keeps_original_report_pointer(self):
        report = deepcopy(self.document)
        target = deepcopy(report["Results"][0]["Vulnerabilities"][0])
        target.update({"PkgName": "curl", "InstalledVersion": "8.0.0", "PkgIdentifier": {"PURL": "pkg:deb/debian/curl@8.0.0"}})
        report["Results"][0]["Vulnerabilities"].append(target)
        report["Metadata"]["OS"] = {}
        result = self.run_adapter(work_package(report, finding_selection={
            "cve": "CVE-2024-0001", "component_name": "curl", "installed_version": "8.0.0", "purl": "pkg:deb/debian/curl@8.0.0",
        }))
        self.assertEqual("COLLECTED", result["status"])
        names = {item["value"]["value"] for item in result["output"]["observations"] if item["predicate"] == "component.name"}
        self.assertEqual({"curl"}, names)
        name_record = next(item for item in result["output"]["observations"] if item["predicate"] == "component.name")
        self.assertIn("/Results/0/Vulnerabilities/1/PkgName", name_record["provenance"]["locator"]["value"])

    def test_image_config_history_and_other_metadata_are_data(self):
        metadata_extract = json.loads((ROOT / "fixtures" / "real_metadata_extract.json").read_text(encoding="utf-8"))
        benign = deepcopy(self.document)
        benign["Metadata"]["ImageConfig"].update(metadata_extract["ImageConfig"])
        result = self.run_adapter(work_package(benign))
        self.assertEqual("COLLECTED", result["status"])

    def test_executable_payload_field_outside_metadata_is_rejected(self):
        dangerous = dict(self.document, Payload={"script": "#!/bin/sh\nrm -rf /"})
        result = self.run_adapter(work_package(dangerous))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

    def test_repeated_package_facts_are_deduplicated_with_unique_observation_ids(self):
        repeated = deepcopy(self.document)
        repeated["Results"][0]["Vulnerabilities"].append(deepcopy(repeated["Results"][0]["Vulnerabilities"][0]))
        result = self.run_adapter(work_package(repeated))
        self.assertEqual("COLLECTED", result["status"])
        observations = result["output"]["observations"]
        self.assertEqual(len(observations), len({item["observation_id"] for item in observations}))
        dedupe_keys = {
            json.dumps(
                {
                    "predicate": item["predicate"],
                    "subject": item.get("subject_proposal", item.get("subject_ref")),
                    "value": item["value"],
                    "locator": item["provenance"]["locator"],
                },
                sort_keys=True,
            )
            for item in observations
        }
        self.assertEqual(len(observations), len(dedupe_keys))


if __name__ == "__main__":
    unittest.main()
