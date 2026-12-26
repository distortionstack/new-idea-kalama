import copy
import json
from pathlib import Path
import tempfile
import unittest

from standalone_patch_assist.assembler import PatchInputAssembler
from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.formatting import format_patch_prompt_input
from standalone_patch_assist.modules import (
    DEFAULT_MODULES, ModuleError, assess_requirements, load_modules,
    prepare_collection_request,
)
from standalone_patch_assist.pipeline import compose_validated_bundle, write_generation_outputs

ROOT = Path(__file__).parents[1]
CASE = ROOT / "artifacts/manual-demo-20261210-112745-196450"


class ModuleTests(unittest.TestCase):
    def setUp(self):
        self.modules = load_modules(DEFAULT_MODULES)
        self.bundle = json.loads((CASE / "generation/evidence_bundle.json").read_text())
        self.controls = json.loads((CASE / "controls.json").read_text())
        self.view = PatchInputAssembler().assemble(self.bundle, strategy="PACKAGE_CHANGE")

    def compose(self, modules):
        return compose_validated_bundle(self.bundle, PromptConfig(), self.controls, modules=modules)

    def test_legacy_prompt_and_default_contract(self):
        legacy = self.compose(None)
        original = (CASE / "generation/final_prompt.txt").read_text()
        instruction = next(part for part in legacy.prompt.split("\n\n") if part.startswith("OUTPUT REQUIREMENTS: Return the entire response"))
        self.assertEqual(f"MODE: {legacy.mode}\n\n{legacy.prompt}".replace(instruction + "\n\n", ""), original)
        default = self.compose(self.modules)
        self.assertEqual(default.mode, "PATCH_GENERATION")
        self.assertEqual(default.formatted["contract_config"]["response_schema"], legacy.formatted["contract_config"]["response_schema"])
        self.assertTrue(default.module_manifest["assessment"]["selected_record_ids"])

    def test_markdown_output_requirement_covers_module_versions_and_readiness(self):
        for modules in (None, self.modules, DEFAULT_MODULES.with_name("runtime-required.json")):
            with self.subTest(modules=str(modules)):
                result = self.compose(modules)
                self.assertIn("plain-text file named response.txt", result.prompt)
                self.assertIn("fenced block labeled json", result.prompt)
                self.assertIn("labeled sh for POSIX_SH, bash for BASH, or python for PYTHON", result.prompt)
                self.assertIn("When no script is required, include only the JSON block", result.prompt)
                self.assertIn("do not render, escape or remove the fences", result.prompt)
                self.assertIn("return the raw text for saving as response.txt", result.prompt)

    def test_required_runtime_changes_real_gate(self):
        strict = self.compose(DEFAULT_MODULES.with_name("runtime-required.json"))
        self.assertEqual(strict.mode, "INFORMATION_REQUIRED")
        self.assertIn("runtime.version", strict.readiness["missing"])
        self.assertFalse(strict.readiness["generation_readiness"]["ready"])
        self.assertFalse(strict.patch_prompt_input["user_controls"]["output_requirements"]["include_script"])
        self.assertIn("runtime.version", strict.prompt)

    def test_each_component_changes_independently(self):
        default = self.compose(self.modules)
        definition = copy.deepcopy(self.modules)
        definition["modules"][0]["llm"] = "Preserve the system-selected strategy and explain package replacement."
        changed = self.compose(definition)
        self.assertNotEqual(default.prompt, changed.prompt)
        self.assertEqual(default.module_manifest["assessment"], changed.module_manifest["assessment"])
        config = copy.deepcopy(self.modules)
        config["modules"][2]["system"]["config"]["max_output_chars"] = 8000
        self.assertEqual(self.compose(config).module_manifest["generation_config"]["max_output_chars"], 8000)

    def test_incompatible_environment_and_strategy_rejected(self):
        for field, values in (("strategies", ["DEPENDENCY_CHANGE"]), ("ecosystems", ["maven"])):
            module = copy.deepcopy(self.modules)
            module["modules"][0]["system"][field] = values
            with self.subTest(field=field), self.assertRaises(ModuleError):
                assess_requirements(self.view, module, "PACKAGE_CHANGE")
        module = copy.deepcopy(self.modules)
        module["modules"][0]["system"]["ecosystems"] = ["debian"]
        self.assertFalse(assess_requirements(self.view, module, "PACKAGE_CHANGE")["required"]["missing"])

    def test_unknown_fields_and_unsafe_policies_rejected(self):
        for key, value in (("choose_strategy", True), ("on_conflict", "IGNORE"), ("required_predicates", ["invented.predicate"]), ("selection", "FIRST_ONLY")):
            data = copy.deepcopy(self.modules)
            data["modules"][0]["system"][key] = value
            with self.subTest(key=key), self.assertRaises(ModuleError):
                load_modules(data)
        data = copy.deepcopy(self.modules)
        data["modules"][2]["system"]["config"]["strategy"] = "DEPENDENCY_CHANGE"
        with self.assertRaises(ModuleError):
            load_modules(data)

    def test_conflicting_required_record_blocks_without_dropping_records(self):
        records = self.view["groups"]["component_information"]["fields"]["component.version"]["records"]
        records[0]["fact_state"] = "CONFLICTING"
        assessment = assess_requirements(self.view, self.modules, "PACKAGE_CHANGE")
        self.assertIn("component.version", assessment["required"]["conflicts"])
        self.assertTrue({record["record_id"] for record in records}.issubset(assessment["selected_record_ids"]))

    def test_required_and_optional_are_combined_across_modules(self):
        module = copy.deepcopy(self.modules)
        module["modules"][1]["system"]["required_predicates"] = ["runtime.version"]
        module["modules"][1]["system"]["optional_predicates"] = []
        assessment = assess_requirements(self.view, module, "PACKAGE_CHANGE")
        self.assertEqual(["runtime.version"], assessment["required"]["missing"])
        self.assertTrue(any(row["module_id"] == "default-fix" for row in assessment["requests"]))

    def test_collection_provider_restrictions_are_applied(self):
        request = {"collection_policy": {"enabled_providers": ["trivy-import"]}}
        legacy = load_modules(Path("research/viper_ra_runs/default-20261217T190554Z/inputs/modules.json"))
        prepared = prepare_collection_request(request, legacy, "PACKAGE_CHANGE")
        self.assertEqual(["trivy-import"], prepared["collection_policy"]["enabled_providers"])
        self.assertNotIn("automatic_acquisition", request["collection_policy"])
        alternative = copy.deepcopy(legacy)
        alternative["modules"][1]["system"]["planner_providers"] = ["package-context"]
        self.assertEqual([], prepare_collection_request(request, alternative, "PACKAGE_CHANGE")["collection_policy"]["enabled_providers"])
        with self.assertRaises(ModuleError):
            prepare_collection_request({"collection_policy": {"tasks": []}}, legacy, "PACKAGE_CHANGE")

    def test_requested_optional_field_reaches_context_projection(self):
        data = {
            "strategy": "PACKAGE_CHANGE",
            "collected_facts": {
                "runtime": {"facts": [{"fact_id": "runtime", "field": "runtime.process", "value": "worker"}]},
                "component": {"facts": [{"fact_id": "name", "field": "component.name", "value": "demo"}]},
            },
        }
        legacy = format_patch_prompt_input(data)
        self.assertNotIn("runtime.process", {fact["field"] for fact in legacy["context_projection"]["facts"]})
        data["module_context_fields"] = ["runtime.process"]
        selected = format_patch_prompt_input(data)
        self.assertIn("runtime.process", {fact["field"] for fact in selected["context_projection"]["facts"]})

    def test_collection_off_switches_are_preserved(self):
        policy = {"automatic_acquisition": False, "acquisition": {"enabled": False}}
        legacy = load_modules(Path("research/viper_ra_runs/default-20261217T190554Z/inputs/modules.json"))
        prepared = prepare_collection_request({"collection_policy": policy}, legacy, "PACKAGE_CHANGE")
        self.assertFalse(prepared["collection_policy"]["automatic_acquisition"])
        self.assertFalse(prepared["collection_policy"]["acquisition"]["enabled"])
        with self.assertRaises(ModuleError):
            prepare_collection_request({"collection_policy": {"read_only": False}}, legacy, "PACKAGE_CHANGE")

    def test_composer_defaults_do_not_duplicate_research_profile_definitions(self):
        fix = next(module for module in self.modules["modules"] if module["kind"] == "FIX_STRATEGY")
        self.assertNotIn("research_strategy_definitions", fix)

    def test_module_outputs_persist_configuration_and_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.compose(self.modules)
            paths = write_generation_outputs(directory, self.bundle, result)
            self.assertEqual(self.modules, json.loads(Path(paths["module_manifest.json"]).read_text())["module_configuration"])
            self.assertEqual("standalone.patch-response/v4", json.loads(Path(paths["contract_configuration.json"]).read_text())["version"])


if __name__ == "__main__":
    unittest.main()
