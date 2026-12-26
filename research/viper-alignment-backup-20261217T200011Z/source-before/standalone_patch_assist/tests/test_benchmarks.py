import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, FormatChecker

from standalone_patch_assist.benchmarks import evaluate_benchmark


ROOT = Path(__file__).parents[1]
SCHEMA = json.loads((ROOT / "contracts/v1/patch-prompt-input.schema.json").read_text(encoding="utf-8"))


class BenchmarkIntegrationTests(unittest.TestCase):
    def test_real_preserved_reports_reach_the_standalone_pipeline(self):
        validator = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
        # B01 contains distinct affected Apache packages; identity binding no
        # longer turns that valid multiplicity into a false conflict.
        expected = {"B01": "PATCH_GENERATION", "B02": "INFORMATION_REQUIRED", "B03": "PATCH_GENERATION"}
        for case, strategy in (("B01", "PACKAGE_CHANGE"), ("B02", "ARTIFACT_REPLACEMENT"), ("B03", "DEPENDENCY_CHANGE")):
            with self.subTest(case=case):
                result, metadata = evaluate_benchmark(case, strategy)
                self.assertEqual("COLLECTED", metadata["collection_status"])
                self.assertEqual(expected[case], result.mode)
                self.assertGreater(metadata["observations"], 0)
                self.assertEqual([], list(validator.iter_errors(result.patch_prompt_input)))

    def test_b03_prompt_is_deterministic(self):
        first, _ = evaluate_benchmark("B03", "DEPENDENCY_CHANGE")
        second, _ = evaluate_benchmark("B03", "DEPENDENCY_CHANGE")
        self.assertEqual(first.prompt, second.prompt)
        self.assertEqual(first.patch_prompt_input, second.patch_prompt_input)
        self.assertIn("struts2-core", first.prompt)


if __name__ == "__main__":
    unittest.main()
