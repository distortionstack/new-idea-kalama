import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).parents[1]
REPO = ROOT.parent
BUNDLE = REPO / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"


class CliTests(unittest.TestCase):
    def test_json_export_is_offline_and_structured(self):
        completed = subprocess.run(
            [sys.executable, "-m", "standalone_patch_assist.cli", "--bundle", str(BUNDLE), "--strategy", "PACKAGE_CHANGE", "--format", "json"],
            cwd=REPO,
            check=True,
            capture_output=True,
            text=True,
        )
        result = json.loads(completed.stdout)
        self.assertEqual("PACKAGE_CHANGE", result["strategy"])
        self.assertEqual("INFORMATION_REQUIRED", result["mode"])
        self.assertIn("patch_prompt_input", result)


if __name__ == "__main__":
    unittest.main()
