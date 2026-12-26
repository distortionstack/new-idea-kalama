"""Keep profile-generation coverage aligned with each profile's declared strategies."""

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class ProfileGenerationCoverageTests(unittest.TestCase):
    def _config(self, profile):
        path = ROOT / "research_profiles" / profile / "generation.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_all_decision_strategies_have_explicit_generation_status(self):
        expected = {
            "viper": {"PACKAGE_CHANGE", "DEPENDENCY_CHANGE", "ARTIFACT_REPLACEMENT", "BASE_IMAGE_CHANGE"},
            "self_patch": {"WHOLE_UPGRADE", "TARGETED_OS_PACKAGE", "TARGETED_PIP_PACKAGE", "TARGETED_SOURCE_BUILD"},
            "fixing_outside_the_box": {
                "FOB-01", "FOB-02", "FOB-04", "FOB-05", "FOB-06", "FOB-07", "FOB-08", "FOB-09", "FOB-10",
                "FOB-11", "FOB-12", "FOB-13", "FOB-15", "FOB-16", "FOB-17", "FOB-18", "FOB-20",
            },
        }
        for profile, strategy_ids in expected.items():
            with self.subTest(profile=profile):
                strategies = self._config(profile)["strategies"]
                self.assertEqual(strategy_ids, set(strategies))
                if profile == "fixing_outside_the_box":
                    self.assertEqual(strategy_ids, set(self._config(profile)["active_patch_tactics"]))
                for strategy_id, entry in strategies.items():
                    definition = entry["profile_strategy_prompt_definition"]
                    generation = entry["generation"]
                    self.assertTrue(definition.get("objective"), strategy_id)
                    self.assertTrue(definition.get("strategy_basis"), strategy_id)
                    self.assertTrue(definition.get("provenance"), strategy_id)
                    self.assertTrue(generation.get("reason") or generation.get("status") == "READY_FOR_COMPOSITION", strategy_id)
                    self.assertIn(generation.get("status"), {
                        "READY_FOR_COMPOSITION", "INCOMPLETE", "UNSUPPORTED",
                    })
                    self.assertIn("readiness", generation)
                    self.assertIn("response_contract", generation)
                    self.assertIn("validation", generation)
                    implementation = generation.get("implementation_status", generation["status"])
                    self.assertIn(implementation, {"READY_FOR_COMPOSITION", "IMPLEMENTATION_READY"})
                    self.assertEqual(generation["response_contract"], generation["validation"]["contract_id"])
                    if generation["status"] == "READY_FOR_COMPOSITION":
                        self.assertEqual("READY_FOR_COMPOSITION", definition["status"])
                    else:
                        self.assertEqual("IMPLEMENTATION_READY", definition["implementation_status"])
                        expected = "ADJUDICATED" if profile == "fixing_outside_the_box" else "NOT_ADJUDICATED"
                        self.assertEqual(expected, generation["case_readiness"]["status"])

    def test_ponta_is_not_an_active_profile(self):
        from standalone_patch_assist.profile_pipeline import PROFILE_NAMES

        self.assertNotIn("ponta", PROFILE_NAMES)
        definitions = json.loads((ROOT / "research_profiles/ponta/definitions.json").read_text(encoding="utf-8"))
        self.assertEqual("REFERENCE_ONLY", definitions["status"])

    def test_death_is_not_an_active_profile(self):
        from standalone_patch_assist.profile_pipeline import PROFILE_NAMES

        self.assertNotIn("death_is_not_the_end", PROFILE_NAMES)
        definitions = json.loads((ROOT / "research_profiles/death_is_not_the_end/definitions.json").read_text(encoding="utf-8"))
        self.assertEqual("REFERENCE_ONLY", definitions["status"])

    def test_implicit_update_has_complete_config(self):
        implicit = self._config("death_is_not_the_end")["strategies"]["IMPLICIT_UPDATE"]
        self.assertNotIn("FOB-31", self._config("fixing_outside_the_box")["strategies"])
        self.assertNotIn("FOB-03", self._config("fixing_outside_the_box")["strategies"])
        self.assertNotIn("FOB-21", self._config("fixing_outside_the_box")["strategies"])
        self.assertEqual("READY_FOR_COMPOSITION", implicit["generation"]["status"])
        self.assertIn("same-tag", " ".join(implicit["profile_strategy_prompt_definition"]["prompt_sections"]["required_evidence"]).lower())
        instructions = implicit["profile_strategy_prompt_definition"]["prompt_sections"]["instructions"]
        self.assertTrue(any("do not edit the from line" in item.casefold() for item in instructions))
        self.assertTrue(implicit["generation"]["validation"]["remediation_step_recognizers"]["forbidden"])

    def test_zero_shot_direct_profile_has_its_own_complete_contract(self):
        from standalone_patch_assist.profile_pipeline import PROFILE_NAMES

        self.assertNotIn("zero_shot_vulnerability_repair", PROFILE_NAMES)
        config = self._config("zero_shot_vulnerability_repair")
        self.assertEqual("DIRECT_PROFILE_GENERATION", config["generation_mode"])
        self.assertEqual("ZERO_SHOT_CODE_REPAIR", config["strategy"])
        self.assertTrue(config["readiness"]["required"])
        self.assertEqual(config["response_contract"], config["validation"]["contract_id"])


if __name__ == "__main__":
    unittest.main()
