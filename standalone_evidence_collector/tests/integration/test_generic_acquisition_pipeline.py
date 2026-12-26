import json
from pathlib import Path
import unittest

from standalone_evidence_collector.service.collector import EvidenceCollectorService
from standalone_evidence_collector.validation import validate_bundle


ROOT = Path(__file__).resolve().parents[3]
B03_REPORT = ROOT / "Download/trivy_NtNJP/trivy-vulhub-struts2-2.3.30.json"
B03_ROOTFS = ROOT / "didn't use/download/struts2-rootfs"


def _limits() -> dict[str, int]:
    return {
        "max_candidates": 100,
        "max_candidate_expansions": 100,
        "max_network_requests": 0,
        "max_download_bytes": 0,
        "max_snapshot_bytes": 4_000_000,
        "max_collection_duration_seconds": 30,
        "max_parallelism": 1,
        "max_provider_timeout_seconds": 5,
        "max_retries_per_task": 0,
    }


@unittest.skipUnless(B03_REPORT.is_file() and B03_ROOTFS.is_dir(), "preserved B03 artifacts are unavailable")
class GenericAcquisitionPipelineTests(unittest.TestCase):
    def _collect(self, reference: str):
        report = json.loads(B03_REPORT.read_text(encoding="utf-8"))
        policy = {
            "requested_at": "2026-12-06T00:00:00Z",
            "automatic_acquisition": True,
            "acquisition": {
                "enabled": True,
                "local_context_roots": [str(B03_ROOTFS)],
                "local_context": {
                    "max_scan_entries": 100_000,
                    "max_files": 1_000,
                    "max_total_bytes": 4_000_000,
                },
                "maven_rootfs_roots": [str(B03_ROOTFS)],
                "maven": {"max_artifact_bytes": 2_000_000, "max_snapshot_bytes": 4_000_000},
            },
        }
        return EvidenceCollectorService().collect(
            target_image={
                "reference": reference,
                "digest": "sha256:b992e080d8e5ad332bf526ae26124d28f56ca4fc9e0eaa91510dbee9870eb2c8",
            },
            trivy_report=report,
            finding_selection="CVE-2017-5638",
            collection_policy=policy,
            resource_limits=_limits(),
        )

    def test_b03_collects_real_local_maven_context_through_generic_pipeline(self):
        result = self._collect("vulhub/struts2:2.3.30")
        try:
            self.assertEqual("PARTIAL", result.collection_status)
            self.assertTrue(validate_bundle(result.bundle).valid)
            providers = {item["provider_name"] for item in result.bundle["provider_results"]}
            self.assertTrue(
                {"trivy-import", "trivy-image-binding", "component-identity", "maven-registry-metadata", "dependency-graph"}
                <= providers
            )
            self.assertTrue(any(item["provider_name"] == "dependency-graph" and item["status"] == "PARTIAL" for item in result.bundle["provider_results"]))
            self.assertTrue(result.bundle["sources"])
            self.assertTrue(result.bundle["evidence_references"])
        finally:
            result.close()

    def test_non_hardcoded_target_uses_same_acquisition_plan(self):
        result = self._collect("customer/non-hardcoded:42")
        try:
            self.assertTrue(validate_bundle(result.bundle).valid)
            self.assertEqual("customer/non-hardcoded:42", result.bundle["request"]["target_reference"]["requested_reference"])
            self.assertNotIn("strategy", result.bundle["request"])
        finally:
            result.close()

    def test_component_identity_and_installed_occurrence_are_separate(self):
        result = self._collect("vulhub/struts2:2.3.30")
        try:
            subjects = result.bundle["identities"]["subjects"]
            components = [item for item in subjects if item.get("subject_kind") == "component"]
            occurrences = [item for item in subjects if item.get("subject_kind") == "component_instance"]
            self.assertTrue(components)
            self.assertTrue(occurrences)
            location_subjects = {
                item.get("subject_ref")
                for item in result.bundle["observations"]
                if item.get("predicate") == "component.location"
                and "pom.xml" not in str(item.get("value", {}).get("value", ""))
            }
            self.assertTrue(location_subjects)
            self.assertTrue(location_subjects <= {item.get("subject_id") for item in occurrences})
        finally:
            result.close()


if __name__ == "__main__":
    unittest.main()
