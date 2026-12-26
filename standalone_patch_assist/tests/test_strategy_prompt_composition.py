"""Profile prompts are selected by research strategy and missing evidence abstains."""

import unittest

from standalone_patch_assist.modules import DEFAULT_MODULES, load_modules
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle
from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle
from standalone_patch_assist.tests.test_profile_self_patch import _package_bundle


class StrategyPromptCompositionTests(unittest.TestCase):
    def test_default_json_has_no_copied_profile_definition_content(self):
        modules = load_modules(DEFAULT_MODULES)
        fix = next(module for module in modules["modules"] if module["kind"] == "FIX_STRATEGY")
        self.assertNotIn("research_strategy_definitions", fix)

    def test_profile_strategy_prompt_is_sent_and_missing_fob_evidence_abstains(self):
        cases = (
            (_package_bundle(), "self_patch", {}),
            (synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk")), "viper", {}),
            (
                synthetic_bundle(
                    ("package.installed_version", "3.1.4"), ("package.manager", "apk"),
                    ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "apk"),
                    ("component.version", "3.1.4"), ("target.os.name", "alpine"),
                ),
                "fixing_outside_the_box", {"tactic_id": "FOB-31"},
            ),
        )
        for bundle, profile, controls in cases:
            with self.subTest(profile=profile):
                result = compose_profiled_bundle(bundle, controls, profile=profile, authority=lambda *_: True)
                if profile == "fixing_outside_the_box":
                    self.assertIsNone(result.prompt_result)
                    self.assertEqual("INSUFFICIENT_EVIDENCE", result.decision.status)
                    self.assertEqual("NOT_APPLICABLE", result.manifest["generation_status"])
                else:
                    self.assertIsNotNone(result.prompt_result)
                    self.assertIn("PROFILE STRATEGY DEFINITION", result.prompt_result.prompt)
                    self.assertNotIn("SYSTEM RESEARCH STRATEGY GUIDANCE", result.prompt_result.prompt)
                    self.assertEqual(profile, result.prompt_result.module_manifest["profile_id"])

if __name__ == "__main__":
    unittest.main()
