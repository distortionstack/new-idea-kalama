import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).parents[2]
BUNDLE = ROOT.parent / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"
B03_REPORT = ROOT.parent / "docs/lab/trivy_NtNJP/trivy-vulhub-struts2-2.3.30.json"
B02_REPORT = Path("/home/distorion/Downloads/resLLMtest/baseline-trivy.json")


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "standalone_patch_assist.cli", *args],
        cwd=ROOT.parent,
        capture_output=True,
        text=True,
    )


class UnifiedCliTests(unittest.TestCase):
    def test_help_lists_unified_subcommands(self):
        completed = run_cli("--help")

        self.assertEqual(0, completed.returncode, completed.stderr)
        for command in ("collect", "generate", "run", "validate"):
            self.assertIn(command, completed.stdout)

    def test_universal_invocation_uses_generic_strategy(self):
        completed = run_cli(
            "--bundle",
            str(BUNDLE),
            "--strategy",
            "UNIVERSAL_STRATEGY",
            "--format",
            "json",
        )

        self.assertEqual(0, completed.returncode, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual("UNIVERSAL_STRATEGY", result["strategy"])
        self.assertIn(result["mode"], {"PATCH_GENERATION", "INFORMATION_REQUIRED"})

    def test_mechanism_names_are_not_cli_generation_selectors(self):
        completed = run_cli("generate", "--bundle", str(BUNDLE), "--strategy", "PACKAGE_CHANGE")
        self.assertNotEqual(0, completed.returncode)

    def test_generate_writes_the_complete_output_set(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = run_cli(
                "generate",
                "--bundle",
                str(BUNDLE),
                "--strategy",
                "UNIVERSAL_STRATEGY",
                "--output-dir",
                directory,
            )

            self.assertEqual(0, completed.returncode, completed.stderr)
            expected = {
                "evidence_bundle.json",
                "patch_prompt_input.json",
                "evidence_coverage.json",
                "readiness.json",
                "final_prompt.txt",
                "response_schema.json",
            }
            self.assertEqual(expected, {path.name for path in Path(directory).iterdir()})
            patch_input = json.loads((Path(directory) / "patch_prompt_input.json").read_text(encoding="utf-8"))
            readiness = json.loads((Path(directory) / "readiness.json").read_text(encoding="utf-8"))
            self.assertIn("collected_facts", patch_input)
            self.assertIn("ready", readiness)
            self.assertTrue((Path(directory) / "final_prompt.txt").read_text(encoding="utf-8"))

    def test_generate_persists_controls_and_reproducibility_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = run_cli(
                "generate",
                "--bundle",
                str(BUNDLE),
                "--strategy",
                "UNIVERSAL_STRATEGY",
                "--controls",
                json.dumps({"fix_selection_policy": "MINIMUM_FIXED"}),
                "--output-dir",
                directory,
            )

            self.assertEqual(0, completed.returncode, completed.stderr)
            coverage = json.loads((Path(directory) / "evidence_coverage.json").read_text(encoding="utf-8"))
            readiness = json.loads((Path(directory) / "readiness.json").read_text(encoding="utf-8"))
            metadata = coverage["reproducibility"]
            self.assertEqual(coverage["effective_controls"], readiness["effective_controls"])
            self.assertEqual("MINIMUM_FIXED", metadata["invocation_parameters"]["effective_controls"]["fix_selection_policy"]["value"])
            self.assertIn("source_revision", metadata)
            self.assertEqual(
                set(metadata["input_hashes"]),
                {"evidence_bundle_sha256", "patch_prompt_input_sha256", "prompt_sha256"},
            )
            self.assertIn("provider_execution_results", metadata)

    def test_validate_reports_valid_bundle(self):
        completed = run_cli("validate", "--bundle", str(BUNDLE))

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIn("valid", (completed.stdout + completed.stderr).lower())

    def test_invalid_bundle_is_rejected_before_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            invalid = Path(directory) / "invalid.json"
            output = Path(directory) / "output"
            invalid.write_text(json.dumps({"schema": "not-an-evidence-bundle"}), encoding="utf-8")

            completed = run_cli(
                "generate",
                "--bundle",
                str(invalid),
                "--strategy",
                "UNIVERSAL_STRATEGY",
                "--output-dir",
                str(output),
            )

            self.assertNotEqual(0, completed.returncode)
            diagnostic = (completed.stdout + completed.stderr).lower()
            self.assertTrue(any(token in diagnostic for token in ("invalid", "validation", "evidencebundle")), diagnostic)
            self.assertNotIn("traceback", diagnostic)
            self.assertFalse((output / "final_prompt.txt").exists())

    def test_collect_has_actionable_import_boundary_when_service_is_unavailable(self):
        completed = run_cli(
            "collect",
            "--image",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "--trivy-report",
            str(B03_REPORT),
            "--finding",
            "CVE-2017-5638",
        )

        if completed.returncode == 0:
            self.assertNotIn("Traceback", completed.stderr)
            return
        diagnostic = (completed.stdout + completed.stderr).lower()
        self.assertNotIn("traceback", diagnostic)
        self.assertTrue(any(token in diagnostic for token in ("collector", "wp01", "acquisition", "service")), diagnostic)

    def test_run_requires_the_generic_pipeline_boundary(self):
        completed = run_cli("run", "--help")

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIn("strategy", completed.stdout)
        self.assertIn("output", completed.stdout)

    @unittest.skipUnless(B02_REPORT.is_file(), "preserved B02 report is unavailable")
    def test_run_replays_real_b02_report_without_manual_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = run_cli(
                "run",
                "--image",
                "vulhub/solr:8.11.0",
                "--trivy-report",
                str(B02_REPORT),
                "--finding",
                "CVE-2021-44228",
                "--strategy",
                "UNIVERSAL_STRATEGY",
                "--output-dir",
                directory,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertTrue((Path(directory) / "evidence_bundle.json").is_file())
            self.assertTrue((Path(directory) / "patch_prompt_input.json").is_file())
            self.assertIn("UNIVERSAL_STRATEGY", (Path(directory) / "readiness.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
