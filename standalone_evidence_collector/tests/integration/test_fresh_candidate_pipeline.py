import json
import tempfile
import unittest
from pathlib import Path

from standalone_evidence_collector.service.collector import EvidenceCollectorService


class FreshCandidatePipelineTests(unittest.TestCase):
    def test_allowlisted_debian_metadata_reaches_candidate_provider(self):
        report = json.loads((Path(__file__).parents[2] / "tests/providers/adapters/trivy_import/fixtures/valid.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/status").write_text(
                "Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1\nArchitecture: amd64\n\n",
                encoding="utf-8",
            )
            metadata = root / "Packages"
            metadata.write_text(json.dumps({"packages": [{"name": "openssl", "versions": ["3.0.11-2", "3.0.11-3"]}]}), encoding="utf-8")
            result = EvidenceCollectorService().collect(
                target_image={
                    "reference": "example/web:1.0",
                    "trivy_artifact_id": report["ArtifactID"],
                    "architecture": "amd64",
                    "os": {"Family": "debian", "Name": "12"},
                },
                trivy_report=report,
                finding_selection="CVE-2024-0001",
                collection_policy={
                    "automatic_acquisition": True,
                    "acquisition": {
                        "enabled": True,
                        "package_rootfs": str(root),
                        "package": {"allow_network": False},
                        "debian_repository_metadata": {
                            "distribution": "debian",
                            "release": "12",
                            "architecture": "amd64",
                            "paths": [str(metadata)],
                        },
                    },
                    "enabled_providers": [
                        "trivy-import", "trivy-image-binding", "component-identity",
                        "package-context", "candidate-availability",
                    ],
                },
                resource_limits={
                    "max_network_requests": 0,
                    "max_download_bytes": 8_388_608,
                    "max_candidates": 100,
                    "max_candidate_expansions": 100,
                    "max_snapshot_bytes": 1000000,
                    "max_provider_timeout_seconds": 5,
                },
            )
            try:
                self.assertEqual("2.0.0", result.bundle["contract_version"])
                self.assertEqual("2.0.0", result.bundle["request"]["contract_version"])
                self.assertEqual("COLLECTED", next(item["status"] for item in result.bundle["provider_results"] if item["provider_name"] == "candidate-availability"))
                available = [item for item in result.bundle["observations"] if item["predicate"] == "package.available_version"]
                self.assertEqual({"3.0.11-2", "3.0.11-3"}, {item["value"]["value"] for item in available})
                self.assertEqual(2, len({item["subject_ref"] for item in available}))
                candidates = {item["candidate_id"]: item for item in result.bundle["identities"]["candidates"]}
                self.assertEqual(
                    {"3.0.11-2", "3.0.11-3"},
                    {candidates[item["subject_ref"]]["version"] for item in available},
                )
                self.assertTrue(any(item["provider_name"] == "candidate-availability" for item in result.bundle["provider_results"]))
            finally:
                result.close()


if __name__ == "__main__":
    unittest.main()
