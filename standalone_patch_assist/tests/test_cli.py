import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).parents[1]
REPO = ROOT.parent
BUNDLE = REPO / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"


class CliTests(unittest.TestCase):
    def test_collection_request_binds_target_package_to_one_finding(self):
        from standalone_patch_assist.cli import _collection_request

        with TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            image = root / "image.json"
            report.write_text(json.dumps({"Results": []}), encoding="utf-8")
            image.write_text(json.dumps({"reference": "example/image:1"}), encoding="utf-8")
            args = SimpleNamespace(
                trivy_report=str(report), supporting_evidence=[], policy=None, limits=None,
                image=str(image), finding=["CVE-2026-0001"], target_package="openssl",
                target_installed_version="3.0.1", target_purl="pkg:deb/debian/openssl@3.0.1",
            )
            request = _collection_request(args)
            self.assertEqual({
                "cve": "CVE-2026-0001", "component_name": "openssl",
                "installed_version": "3.0.1", "purl": "pkg:deb/debian/openssl@3.0.1",
            }, request["finding_selection"])

    def test_json_export_is_offline_and_structured(self):
        completed = subprocess.run(
            [sys.executable, "-m", "standalone_patch_assist.cli", "--bundle", str(BUNDLE), "--strategy", "UNIVERSAL_STRATEGY", "--format", "json"],
            cwd=REPO,
            check=True,
            capture_output=True,
            text=True,
        )
        result = json.loads(completed.stdout)
        self.assertEqual("UNIVERSAL_STRATEGY", result["strategy"])
        self.assertEqual("INFORMATION_REQUIRED", result["mode"])
        self.assertIn("patch_prompt_input", result)


if __name__ == "__main__":
    unittest.main()
