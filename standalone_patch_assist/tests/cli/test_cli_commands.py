import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).parents[3]
BUNDLE = REPO / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"
MODULE = "standalone_patch_assist.cli"


def run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", MODULE, *arguments],
        cwd=REPO,
        capture_output=True,
        text=True,
    )


class UnifiedCliTests(unittest.TestCase):
    def test_help_lists_unified_commands(self):
        completed = run_cli("--help")

        self.assertEqual(0, completed.returncode, completed.stderr)
        for command in ("collect", "generate", "run", "validate"):
            self.assertIn(command, completed.stdout)
        self.assertIn("usage:", completed.stdout.lower())

    def test_each_unified_command_has_help(self):
        for command in ("collect", "generate", "run", "validate"):
            with self.subTest(command=command):
                completed = run_cli(command, "--help")

                self.assertEqual(0, completed.returncode, completed.stderr)
                self.assertIn("usage:", completed.stdout.lower())
                self.assertIn(command, completed.stdout)

    def test_universal_invocation_uses_generic_generation(self):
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
        self.assertIn("patch_prompt_input", result)

    def test_generate_rejects_invalid_bundle_before_prompt_generation(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            invalid_bundle = Path(temporary_directory) / "invalid-bundle.json"
            invalid_bundle.write_text("{}", encoding="utf-8")
            output_directory = Path(temporary_directory) / "output"

            completed = run_cli(
                "generate",
                "--bundle",
                str(invalid_bundle),
                "--strategy",
                "UNIVERSAL_STRATEGY",
                "--output-dir",
                str(output_directory),
            )

            self.assertNotEqual(0, completed.returncode)
            diagnostic = f"{completed.stdout}\n{completed.stderr}".lower()
            self.assertTrue(
                any(token in diagnostic for token in ("invalid", "bundle", "schema", "required")),
                diagnostic,
            )
            self.assertFalse((output_directory / "final_prompt.txt").exists())

    def test_invalid_strategy_is_rejected_actionably(self):
        completed = run_cli(
            "--bundle",
            str(BUNDLE),
            "--strategy",
            "NOT_A_STRATEGY",
        )

        self.assertNotEqual(0, completed.returncode)
        diagnostic = f"{completed.stdout}\n{completed.stderr}".lower()
        self.assertIn("strategy", diagnostic)

    def test_generate_accepts_controls_and_config_arguments(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            config_path = Path(temporary_directory) / "prompt-config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "version": "1.0.0",
                        "mode": "PROPOSAL",
                        "format": "JSON",
                        "require_provenance": True,
                        "safe_replay": False,
                    }
                ),
                encoding="utf-8",
            )
            output_directory = Path(temporary_directory) / "output"

            completed = run_cli(
                "generate",
                "--bundle",
                str(BUNDLE),
                "--strategy",
                "UNIVERSAL_STRATEGY",
                "--controls",
                json.dumps({"fix_strategy": "UNIVERSAL_STRATEGY"}),
                "--config",
                str(config_path),
                "--output-dir",
                str(output_directory),
            )

            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertTrue((output_directory / "patch_prompt_input.json").exists())
            self.assertTrue((output_directory / "readiness.json").exists())
            self.assertTrue((output_directory / "final_prompt.txt").exists())


if __name__ == "__main__":
    unittest.main()
