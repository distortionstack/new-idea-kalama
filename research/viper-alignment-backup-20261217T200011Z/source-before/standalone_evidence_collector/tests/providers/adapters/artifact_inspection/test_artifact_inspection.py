import hashlib
import io
import json
import socket
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits, run_provider
from standalone_evidence_collector.providers.adapters.artifact_inspection import (
    ARTIFACT_INSPECTION_SPEC,
    SUPPORTED_PREDICATES,
)


IDS = {
    "request": "00000000-0000-4000-8000-000000000001",
    "task": "00000000-0000-4000-8000-000000000012",
    "attempt": "00000000-0000-4000-8000-000000000013",
    "source": "00000000-0000-4000-8000-000000000006",
    "acquisition": "00000000-0000-4000-8000-000000000007",
    "snapshot": "00000000-0000-4000-8000-000000000009",
    "content": "00000000-0000-4000-8000-000000000008",
    "evidence": "00000000-0000-4000-8000-000000000010",
}
ROOT = Path(__file__).parent


class EmptyIdentity:
    pass


class EmptyStorage:
    pass


def provenance(locator="/preserved/artifact"):
    return {
        "source_identity_id": IDS["source"],
        "acquisition_event_id": IDS["acquisition"],
        "snapshot_identity_id": IDS["snapshot"],
        "content_identity_id": IDS["content"],
        "locator": {"kind": "file_path", "value": locator},
        "evidence_reference_ids": [IDS["evidence"]],
        "observed_at": "2026-12-06T00:00:01Z",
    }


def work_package(records, predicates=SUPPORTED_PREDICATES, limits=None):
    return ProviderWorkPackage(
        request_id=IDS["request"],
        task_id=IDS["task"],
        attempt_id=IDS["attempt"],
        provider_id="artifact-inspection",
        inputs={"artifacts": records, "provenance": provenance()},
        requested_predicates=tuple(predicates),
        limits=limits or ResourceLimits(
            max_candidates=10,
            max_candidate_expansions=10,
            max_snapshot_bytes=100_000,
            max_provider_timeout_seconds=1,
        ),
        timeout_seconds=1,
    )


def attempt():
    return {"attempt_id": IDS["attempt"], "task_id": IDS["task"], "state": "COLLECTED", "fact_publication": "ACCEPTED"}


class ArtifactInspectionProviderTests(unittest.TestCase):
    def setUp(self):
        self.pom = json.loads((ROOT / "fixtures" / "b02_pom_metadata.json").read_text(encoding="utf-8"))
        self.jar = json.loads((ROOT / "fixtures" / "b03_jar_manifest.json").read_text(encoding="utf-8"))

    def run_inspection(self, package):
        context = ProviderContext(EmptyIdentity(), EmptyStorage(), allowed_operations=set(), limits=package.limits)
        return run_provider(ARTIFACT_INSPECTION_SPEC, context, package, attempt=attempt())

    def test_b02_pom_and_b03_manifest_records_are_inspected_without_execution(self):
        local_bytes = b"preserved B03 local artifact bytes"
        jar = dict(self.jar, artifact_bytes=local_bytes, media_type="application/java-archive")
        records = [dict(self.pom, provenance=provenance(self.pom["local_path"])), dict(jar, provenance=provenance(self.jar["local_path"]))]
        predicates = (
            "artifact.url",
            "artifact.digest",
            "artifact.media_type",
            "component.location",
            "component.name",
            "component.namespace",
            "component.version",
            "component.ecosystem",
        )
        with patch("builtins.open", side_effect=AssertionError("filesystem access is forbidden")), patch.object(
            socket, "socket", side_effect=AssertionError("network access is forbidden")
        ):
            result = self.run_inspection(work_package(records, predicates))
        self.assertEqual("COLLECTED", result["status"])
        observations = result["output"]["observations"]
        self.assertEqual(IDS["attempt"], {item["origin_attempt_id"] for item in observations}.pop())
        self.assertEqual({IDS["snapshot"]}, {item["provenance"]["snapshot_identity_id"] for item in observations})
        values = {
            (item["predicate"], item["value"]["value"] if item["value"]["value_type"] != "digest" else item["value"]["value"]["value"])
            for item in observations
        }
        self.assertIn(("artifact.digest", hashlib.sha256(local_bytes).hexdigest()), values)
        self.assertIn(("component.name", "struts2-core"), values)
        self.assertIn(("component.namespace", "org.apache.struts"), values)
        self.assertIn(("component.ecosystem", "maven"), values)
        self.assertEqual("PASSED", result["collection_metadata"]["local_content_hash_status"])
        self.assertEqual("NOT_CHECKED", result["collection_metadata"]["authenticity_status"])
        self.assertTrue(all(item["provenance"]["locator"]["kind"] == "provider_record" for item in observations))

    def test_missing_signature_is_unknown_not_negative_evidence(self):
        result = self.run_inspection(work_package([dict(self.pom, provenance=provenance())], ("artifact.signature",)))
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(["UNKNOWN_VALUE"], [item["code"] for item in result["warnings"]])
        self.assertEqual([], [item["predicate"] for item in result["output"]["observations"]])
        self.assertNotIn("artifact.signature", [item["predicate"] for item in result["output"]["observations"]])

    def test_independent_record_provenance_is_used_for_all_observations(self):
        scanner_provenance = provenance("/scanner/artifact.jar")
        artifact_provenance = {
            **provenance("/independent/artifact.jar"),
            "source_identity_id": "00000000-0000-4000-8000-000000000106",
            "acquisition_event_id": "00000000-0000-4000-8000-000000000107",
            "snapshot_identity_id": "00000000-0000-4000-8000-000000000109",
            "content_identity_id": "00000000-0000-4000-8000-000000000108",
            "evidence_reference_ids": ["00000000-0000-4000-8000-000000000110"],
        }
        package = work_package([dict(self.pom, provenance=artifact_provenance)], ("component.name",))
        package = replace(package, inputs={**package.inputs, "provenance": scanner_provenance})
        result = self.run_inspection(package)
        self.assertEqual("COLLECTED", result["status"])
        observation = result["output"]["observations"][0]
        self.assertEqual(artifact_provenance["source_identity_id"], observation["provenance"]["source_identity_id"])
        self.assertEqual(artifact_provenance["acquisition_event_id"], observation["provenance"]["acquisition_event_id"])
        self.assertEqual(artifact_provenance["snapshot_identity_id"], observation["provenance"]["snapshot_identity_id"])
        self.assertEqual(artifact_provenance["content_identity_id"], observation["provenance"]["content_identity_id"])
        self.assertEqual(artifact_provenance["evidence_reference_ids"], observation["evidence_references"])

    def test_missing_record_provenance_does_not_fall_back_to_scanner(self):
        package = work_package([dict(self.pom)], ("component.name",))
        result = self.run_inspection(package)
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("INVALID_REQUEST", result["errors"][0]["code"])
        self.assertEqual([], result["output"]["observations"])

    def test_supplied_signature_is_recorded_without_claiming_authenticity(self):
        record = dict(self.pom, signature="publisher-signature-from-record", provenance=provenance())
        result = self.run_inspection(work_package([record], ("artifact.signature",)))
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual("publisher-signature-from-record", result["output"]["observations"][0]["value"]["value"])
        self.assertEqual("INCONCLUSIVE", result["collection_metadata"]["authenticity_status"])
        self.assertNotEqual("PASSED", result["collection_metadata"]["authenticity_status"])

    def test_xml_pom_and_jar_manifest_bytes_are_read_only_metadata(self):
        jar_buffer = io.BytesIO()
        with zipfile.ZipFile(jar_buffer, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Title: B03\nImplementation-Version: 1.2.3\n")
        pom_bytes = b"<project><groupId>example.org</groupId><artifactId>b02</artifactId><version>1.2.3</version><url>https://project.example/</url></project>"
        records = [
            {"pom": pom_bytes, "provenance": provenance("/preserved/B02/pom.xml")},
            {"artifact_bytes": jar_buffer.getvalue(), "provenance": provenance("/preserved/B03/artifact.jar")},
        ]
        result = self.run_inspection(work_package(records, ("component.name", "component.version", "component.namespace", "component.ecosystem", "artifact.media_type", "artifact.url")))
        self.assertEqual("PARTIAL", result["status"])
        values = {
            (item["predicate"], item["value"]["value"])
            for item in result["output"]["observations"]
            if item["value"]["value_type"] != "digest"
        }
        self.assertIn(("component.name", "b02"), values)
        self.assertIn(("component.namespace", "example.org"), values)
        self.assertIn(("component.name", "B03"), values)
        self.assertIn(("artifact.media_type", "application/java-archive"), values)
        self.assertNotIn(("artifact.url", "https://project.example/"), values)

    def test_digest_mismatch_is_rejected_and_limits_are_enforced(self):
        bad = dict(self.jar, artifact_bytes=b"actual", digest="sha256:" + ("0" * 64), provenance=provenance())
        result = self.run_inspection(work_package([bad]))
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("CONTENT_MISMATCH", result["errors"][0]["code"])

        too_many = ResourceLimits(max_candidates=1, max_candidate_expansions=10, max_snapshot_bytes=100_000, max_provider_timeout_seconds=1)
        result = self.run_inspection(work_package([dict(self.pom, provenance=provenance()), dict(self.jar, provenance=provenance())], limits=too_many))
        self.assertEqual("POLICY_BLOCKED", result["errors"][0]["code"])

    def test_deterministic_result_and_task_attempt_linkage(self):
        record = dict(self.pom, provenance=provenance())
        first = self.run_inspection(work_package([record], ("artifact.url", "component.version")))
        second = self.run_inspection(work_package([record], ("artifact.url", "component.version")))
        self.assertEqual(first, second)
        self.assertEqual(IDS["task"], first["task_id"])
        self.assertEqual(IDS["attempt"], first["attempt_id"])


if __name__ == "__main__":
    unittest.main()
