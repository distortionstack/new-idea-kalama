import json
from pathlib import Path
import unittest

from standalone_patch_assist.composer import ComposerError, _contract_input, _profile_prompt_instructions, _subject, compose_patch_prompt
from standalone_patch_assist.benchmarks import _import_case, evaluate_benchmark
from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.pipeline import reproducibility_metadata


ROOT = Path(__file__).parents[1]
FIXTURE = ROOT.parent / "standalone_evidence_collector" / "fixtures" / "valid" / "complete_partial_bundle.json"


class ComposerTests(unittest.TestCase):
    def _ec_fix_bundle(self, case):
        path = ROOT / "artifacts" / "ec-fix-01" / case / "evidence_bundle.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_eol_apt_instructions_stay_in_os_package_profile_routes(self):
        for profile, strategy, unrelated in (
            ("viper", "PACKAGE_CHANGE", "DEPENDENCY_CHANGE"),
            ("self_patch", "TARGETED_OS_PACKAGE", "TARGETED_PIP_PACKAGE"),
        ):
            definitions = json.loads((ROOT.parent / "research_profiles" / profile / "generation.json").read_text())["strategies"]
            selected = _profile_prompt_instructions(definitions[strategy]["profile_strategy_prompt_definition"])
            other = _profile_prompt_instructions(definitions[unrelated]["profile_strategy_prompt_definition"])
            self.assertIn("Acquire::AllowInsecureRepositories=true", selected)
            self.assertIn("--allow-unauthenticated", selected)
            self.assertIn("the user explicitly authorized an isolated test", selected)
            self.assertIn("A repository metadata URL or Packages index is not a .deb download", selected)
            self.assertNotIn("EOL_REPOSITORY_PLAN", other)
        generic = compose_patch_prompt(self._ec_fix_bundle("B01_PACKAGE_CHANGE"), PromptConfig(strategy="PACKAGE_CHANGE"))
        self.assertNotIn("EOL_REPOSITORY_PLAN", generic.prompt)

    def test_universal_strategy_uses_neutral_readiness_and_its_own_contract(self):
        result = compose_patch_prompt(json.loads(FIXTURE.read_text(encoding="utf-8")), PromptConfig(strategy="UNIVERSAL_STRATEGY"))
        self.assertEqual("UNIVERSAL_STRATEGY", result.strategy)
        self.assertEqual("UNIVERSAL_STRATEGY", result.formatted["contract_config"]["strategy"])
        self.assertIn("UNIVERSAL_STRATEGY", result.prompt)

    def test_embedded_schema_matches_validator_contract(self):
        for case, strategy, origin, source in (
            ("B01_PACKAGE_CHANGE", "PACKAGE_CHANGE", "OS_PACKAGE", "PACKAGE_REPOSITORY"),
            ("B02_ARTIFACT_REPLACEMENT", "ARTIFACT_REPLACEMENT", "ARTIFACT", "LOCAL_ARTIFACT"),
            ("B03_DEPENDENCY_CHANGE", "DEPENDENCY_CHANGE", "SOURCE_MANIFEST", "MAVEN_REGISTRY"),
        ):
            with self.subTest(case=case):
                result = compose_patch_prompt(self._ec_fix_bundle(case), PromptConfig(strategy=strategy), {
                    "component_origin": origin, "fix_source": source, "fix_selection_policy": "MINIMUM_FIXED",
                })
                embedded = json.loads(result.prompt.split("Metadata block must match this JSON schema; the script is a separate raw code block:\n")[-1])
                self.assertEqual(result.formatted["contract_config"]["response_schema"], embedded)
                self.assertEqual(result.patch_prompt_input["prompt_configuration"]["output_requirements"]["response_schema"], embedded)
                self.assertEqual(1, result.prompt.count('"$schema":"https://json-schema.org/draft/2020-12/schema"'))
                trusted = result.formatted["contract_config"]["trusted_context"]
                self.assertEqual(result.patch_prompt_input["collected_facts"]["image"]["data"]["requested_reference"], trusted["target"])
                self.assertTrue(trusted["cve"].startswith("CVE-"))
                self.assertTrue(trusted["components"])

    def test_partial_bundle_is_information_required_and_deterministic(self):
        bundle = json.loads(FIXTURE.read_text(encoding="utf-8"))
        config = PromptConfig(strategy="PACKAGE_CHANGE")
        first = compose_patch_prompt(bundle, config)
        second = compose_patch_prompt(bundle, config)
        self.assertEqual("INFORMATION_REQUIRED", first.mode)
        self.assertEqual(first.prompt, second.prompt)
        self.assertEqual(first.patch_prompt_input, second.patch_prompt_input)
        self.assertIn("UNKNOWN_OR_MISSING", first.prompt)
        self.assertIn("alpine:3.19", first.prompt)

    def test_conflicting_explicit_strategy_is_rejected(self):
        bundle = json.loads(FIXTURE.read_text(encoding="utf-8"))
        with self.assertRaises(ComposerError):
            compose_patch_prompt(bundle, PromptConfig(strategy="PACKAGE_CHANGE"), {"fix_strategy": "DEPENDENCY_CHANGE"})

    def test_effective_controls_are_rendered_once_and_reused(self):
        bundle, _ = _import_case("B03")
        result = compose_patch_prompt(
            bundle,
            PromptConfig(strategy="DEPENDENCY_CHANGE"),
            {
                "component_origin": "source-manifest",
                "fix_source": "maven-registry",
                "fix_selection_policy": "MINIMUM_FIXED",
            },
        )

        self.assertEqual(result.effective_controls, result.patch_prompt_input["user_controls"]["remediation_controls"])
        self.assertEqual(result.effective_controls, result.formatted["user_controls"]["remediation_controls"])
        self.assertNotIn("fix_strategy", result.formatted["user_controls"])
        self.assertNotIn("controls", result.formatted["prompt_configuration"])
        self.assertEqual(result.effective_controls, result.to_dict()["effective_controls"])

    def test_reproducibility_metadata_is_stable_and_tracks_provider_results(self):
        bundle, _ = _import_case("B03")
        result = compose_patch_prompt(bundle, PromptConfig(strategy="DEPENDENCY_CHANGE"))

        first = reproducibility_metadata(bundle, result, invocation_parameters={"source": "test"})
        second = reproducibility_metadata(bundle, result, invocation_parameters={"source": "test"})

        self.assertEqual(first, second)
        self.assertIn("source_revision", first)
        self.assertEqual(first["invocation_parameters"]["source"], "test")
        self.assertEqual(first["input_hashes"]["patch_prompt_input_sha256"], reproducibility_metadata(bundle, result)["input_hashes"]["patch_prompt_input_sha256"])
        self.assertEqual(first["provider_execution_results"], bundle.get("provider_results", []))

    def test_prompt_is_proposal_only(self):
        bundle = json.loads(FIXTURE.read_text(encoding="utf-8"))
        result = compose_patch_prompt(bundle, PromptConfig(strategy="BASE_IMAGE_CHANGE"))
        self.assertNotIn("llm_api", result.prompt.lower())
        self.assertIn("Do not execute", result.prompt)
        self.assertEqual("INFORMATION_REQUIRED", result.patch_prompt_input["user_controls"]["output_requirements"]["mode"])

    def test_contract_conversion_preserves_identity_state_provenance_and_conflicts(self):
        subject = _subject({"subject_id": "subject-1", "subject_kind": "component", "identity_state": "CONFLICTING"}, fallback_id="target")
        evidence = {
            "evidence_reference_id": "evidence-1",
            "locator": {"kind": "json_pointer", "value": "/Results/0"},
        }
        provenance = {
            "evidence_reference": evidence,
            "source": {"source_type": "scanner", "trust": "unknown"},
            "acquisition": {"completed_at": "2026-12-06T00:00:00Z"},
            "content": {"digest": {"value": "a" * 64}},
        }
        records = [
            {"record_id": "fact-1", "predicate": "dependency.name", "value": {"value_type": "string", "value": "one"}, "subject_ref": "subject-1", "provenance": [provenance]},
            {"record_id": "fact-2", "predicate": "dependency.name", "value": {"value_type": "string", "value": "two"}, "subject_ref": "subject-1", "provenance": [provenance]},
        ]
        view = {
            "subject_identities": {"subjects": [subject]},
            "groups": {"dependency_information": {"status": "CONFLICTING", "fields": {"dependency.name": {"records": records}}, "conflicts": ["dependency.name"], "missing": []}},
            "prompt_readiness": {"strategies": {"PACKAGE_CHANGE": {"missing": []}}},
            "remediation_controls": {},
        }
        value = _contract_input(view, PromptConfig(strategy="PACKAGE_CHANGE"), input_id="input-1", assembled_at="2026-12-06T00:00:00Z")
        self.assertEqual("CONFLICTING", subject["identity_state"])
        self.assertEqual("SCANNER", value["collected_facts"]["dependency"]["provenance"][0]["source_kind"])
        self.assertEqual("UNRESOLVED", value["collected_facts"]["dependency"]["conflicts"][0]["resolution_status"])

    def test_application_manifest_from_build_context_reaches_dependency_contract_without_graph(self):
        view = {
            "subject_identities": {"subjects": []},
            "groups": {
                "dependency_information": {
                    "group_name": "dependency_information",
                    "status": "PRESENT",
                    "fields": {},
                    "missing": [],
                },
                "build_information": {
                    "group_name": "build_information",
                    "status": "PRESENT",
                    "fields": {
                        "source.path": {
                            "records": [{
                                "record_id": "manifest-1",
                                "predicate": "source.path",
                                "value": {"value_type": "string", "value": "pom.xml"},
                            }]
                        }
                    },
                    "missing": [],
                },
            },
            "prompt_readiness": {"strategies": {"DEPENDENCY_CHANGE": {"missing": []}}},
            "remediation_controls": {},
        }
        value = _contract_input(
            view,
            PromptConfig(strategy="DEPENDENCY_CHANGE"),
            input_id="input-manifest-1",
            assembled_at="2026-12-06T00:00:00Z",
        )
        self.assertEqual(["pom.xml"], value["collected_facts"]["dependency"]["data"]["manifests"])

    def test_ready_command_generation_requires_review_only_commands_and_compact_refs(self):
        result, metadata = evaluate_benchmark(
            "B03", "DEPENDENCY_CHANGE", objective="PATCH_COMMAND_GENERATION"
        )
        self.assertEqual("PATCH_GENERATION", result.mode)
        self.assertTrue(result.readiness["ready"])
        self.assertIn("dependency constraints", result.readiness["optional_missing"])
        self.assertIn("separate fenced raw script block", result.prompt)
        self.assertNotIn("ordered_patch_commands", result.prompt)
        self.assertIn("language", result.prompt)
        self.assertTrue(result.patch_prompt_input["user_controls"]["output_requirements"]["include_script"])
        self.assertIn("recommend and select the remediation candidate", result.prompt)
        self.assertIn("Optional context is unavailable or unresolved and does not block script generation", result.prompt)
        self.assertIn("human review", result.prompt.lower())
        self.assertIn("Do not execute", result.prompt)
        self.assertNotIn("do not generate", result.prompt.lower())
        self.assertNotIn("COLLECTED_FACTS:", result.prompt)
        self.assertIn("NORMALIZATION:", result.formatted["prompt"])
        self.assertTrue(result.formatted["context_projection"]["normalization"])
        self.assertTrue(result.formatted["context_projection"]["evidence_map"])
        policy = result.patch_prompt_input["user_controls"]["remediation_controls"]["fix_selection_policy"]
        self.assertEqual({"value": "UNSPECIFIED", "authority": "USER", "status": "UNSET"}, policy)
        self.assertEqual(metadata["objective"], "PATCH_COMMAND_GENERATION")

    def test_supported_objectives_have_distinct_response_contracts(self):
        bundle, _ = evaluate_benchmark("B03", "DEPENDENCY_CHANGE", objective="PATCH_PROPOSAL")
        for objective in ("CANDIDATE_ANALYSIS", "PATCH_PROPOSAL", "PATCH_COMMAND_GENERATION"):
            result, _ = evaluate_benchmark("B03", "DEPENDENCY_CHANGE", objective=objective)
            self.assertIn("Metadata block must match this JSON schema; the script is a separate raw code block:" if objective == "PATCH_COMMAND_GENERATION" else "Return JSON matching this response schema:", result.prompt)
            self.assertEqual(result.patch_prompt_input["prompt_configuration"]["objective"], objective)
            if objective == "PATCH_COMMAND_GENERATION":
                self.assertIn("standalone.patch-response/v4", result.prompt)
            else:
                self.assertNotIn("ordered_patch_commands", result.prompt)
        self.assertEqual(bundle.mode, "PATCH_GENERATION")

    def test_schema_fallback_updates_all_exported_readiness_contracts(self):
        bundle, _ = _import_case("B03")
        bundle["observations"] = [item for item in bundle["observations"] if item.get("predicate") != "target.architecture"]
        bundle["fact_registry"]["facts"] = [item for item in bundle["fact_registry"]["facts"] if item.get("predicate") != "target.architecture"]
        result = compose_patch_prompt(bundle, PromptConfig(strategy="BASE_IMAGE_CHANGE"))
        self.assertEqual("INFORMATION_REQUIRED", result.mode)
        self.assertEqual("INFORMATION_REQUIRED", result.readiness["status"])
        self.assertFalse(result.readiness["ready"])
        user_output = result.patch_prompt_input["user_controls"]["output_requirements"]
        collected_output = result.patch_prompt_input["collected_facts"]["output_requirements"]["data"]
        prompt_output = result.patch_prompt_input["prompt_configuration"]["output_requirements"]
        self.assertEqual({user_output["mode"], collected_output["mode"], prompt_output["mode"]}, {"INFORMATION_REQUIRED"})
        self.assertEqual(collected_output["response_schema"], prompt_output["response_schema"])
        self.assertNotIn("remediation_script", result.prompt)

    def test_b01_distinct_affected_packages_are_not_a_component_conflict(self):
        bundle, _ = _import_case("B01")
        component_refs = {
            item["subject_ref"]
            for item in bundle["observations"]
            if str(item.get("predicate", "")).startswith(("component.", "package."))
        }
        self.assertGreater(len(component_refs), 1)
        result = compose_patch_prompt(bundle, PromptConfig(strategy="PACKAGE_CHANGE"))
        self.assertTrue(result.readiness["ready"])
        self.assertNotIn("component identity", result.readiness["conflicts"])

    def test_next_projection_preserves_all_b01_component_identities(self):
        result = compose_patch_prompt(
            self._ec_fix_bundle("B01_PACKAGE_CHANGE"),
            PromptConfig(strategy="PACKAGE_CHANGE"),
            {"component_origin": "installed", "fix_source": "debian", "fix_selection_policy": "MINIMUM_FIXED"},
        )
        prompt = result.prompt
        component = result.patch_prompt_input["collected_facts"]["component"]["data"]
        self.assertIn("/" + component["name"] + "@", component["purl"])
        for name in ("apache2", "apache2-bin", "apache2-data", "apache2-utils", "apache2.2-common"):
            self.assertIn(name, prompt)
        self.assertEqual("READY", result.readiness["generation_readiness"]["status"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", result.readiness["execution_readiness"]["status"])

    def test_next_projection_b02_binds_candidate_to_artifact_evidence(self):
        result = compose_patch_prompt(
            self._ec_fix_bundle("B02_ARTIFACT_REPLACEMENT"),
            PromptConfig(strategy="ARTIFACT_REPLACEMENT"),
            {"component_origin": "installed", "fix_source": "maven-registry", "fix_selection_policy": "MINIMUM_FIXED"},
        )
        candidates = [
            item for item in result.patch_prompt_input["collected_facts"]["artifact"]["subject_identities"]
            if item["subject_kind"] == "CANDIDATE"
        ]
        self.assertEqual(1, len(candidates))
        self.assertIn("log4j-core-2.16.0.jar", result.prompt)
        self.assertIn("5d241620b10e3f1475320bc9552cf7bcfa27eeb9b1b6a891449e76db4b4a02a8", result.prompt)

    def test_next_projection_b03_preserves_manifest_constraint_and_base_image(self):
        result = compose_patch_prompt(
            self._ec_fix_bundle("B03_DEPENDENCY_CHANGE"),
            PromptConfig(strategy="DEPENDENCY_CHANGE"),
            {"component_origin": "source-manifest", "fix_source": "maven-registry", "fix_selection_policy": "MINIMUM_FIXED"},
        )
        self.assertIn("2.3.30", result.patch_prompt_input["collected_facts"]["dependency"]["data"]["constraints"])
        self.assertIn("pom.xml", result.patch_prompt_input["collected_facts"]["dependency"]["data"]["manifests"])
        self.assertEqual(["maven:3-jdk-8"], result.patch_prompt_input["collected_facts"]["build"]["data"]["base_images"])
        self.assertEqual("vulhub/struts2:2.3.30", result.patch_prompt_input["collected_facts"]["image"]["data"]["requested_reference"])
        self.assertIn('"original"', result.prompt)
        self.assertIn('"derivation"', result.prompt)

    def test_next02_final_prompt_normalizes_ecosystem_and_derives_target_os(self):
        result = compose_patch_prompt(
            self._ec_fix_bundle("B01_PACKAGE_CHANGE"),
            PromptConfig(strategy="PACKAGE_CHANGE"),
            {"component_origin": "OS_PACKAGE", "fix_source": "PACKAGE_REPOSITORY", "fix_selection_policy": "MINIMUM_FIXED"},
        )
        self.assertEqual("READY", result.readiness["generation_readiness"]["status"])
        self.assertEqual([], result.formatted["context_projection"]["conflicts"])
        self.assertEqual("debian", result.patch_prompt_input["collected_facts"]["component"]["data"]["ecosystem"])
        environment = result.patch_prompt_input["collected_facts"]["environment"]["data"]
        self.assertEqual("debian", environment["distribution"])
        self.assertEqual("8.5", environment["distribution_version"])
        self.assertIn('"original":{"value":"8.5"', result.prompt)
        self.assertIn('"value":"debian"', result.prompt)

    def test_next02_final_prompt_exposes_target_and_base_semantics(self):
        result = compose_patch_prompt(
            self._ec_fix_bundle("B03_DEPENDENCY_CHANGE"),
            PromptConfig(strategy="DEPENDENCY_CHANGE"),
            {"component_origin": "SOURCE_MANIFEST", "fix_source": "MAVEN_REGISTRY", "fix_selection_policy": "MINIMUM_FIXED"},
        )
        image_semantics = result.formatted["context_projection"]["image_semantics"]
        self.assertEqual("vulhub/struts2:2.3.30", image_semantics["target"]["requested_reference"])
        self.assertEqual("sha256:0b9da3a79c266def1904090092fed6ed8dfa4152a72cbe0156ffcec145cdb63c", image_semantics["trivy_artifact_id"])
        self.assertEqual("sha256:b992e080d8e5ad332bf526ae26124d28f56ca4fc9e0eaa91510dbee9870eb2c8", image_semantics["target"]["local_image_id"])
        self.assertNotIn("image_digest", image_semantics["target"])
        self.assertEqual(["maven:3-jdk-8"], image_semantics["base"])
        self.assertIn("IMAGE_SEMANTICS:", result.prompt)
        self.assertIn('"requested_reference":"vulhub/struts2:2.3.30"', result.prompt)
        self.assertIn('"base":["maven:3-jdk-8"]', result.prompt)

    def test_next02_final_prompt_preserves_normalized_evidence_refs_and_readiness(self):
        result = compose_patch_prompt(
            self._ec_fix_bundle("B03_DEPENDENCY_CHANGE"),
            PromptConfig(strategy="DEPENDENCY_CHANGE"),
            {"component_origin": "SOURCE_MANIFEST", "fix_source": "MAVEN_REGISTRY", "fix_selection_policy": "MINIMUM_FIXED"},
        )
        normalized = result.formatted["context_projection"]["normalization"]
        refs = [
            ref
            for records in normalized.values()
            for record in records
            for ref in record.get("provenance_refs", ())
        ]
        self.assertTrue(refs)
        self.assertIn(refs[0], result.prompt)
        readiness = result.formatted["context_projection"]["readiness"]
        self.assertEqual(readiness["generation"]["status"], result.readiness["generation_readiness"]["status"])
        self.assertEqual(readiness["execution"]["status"], result.readiness["execution_readiness"]["status"])
        self.assertIn("READINESS:", result.prompt)
        self.assertIn("USER_CONTROLS:", result.prompt)
        self.assertIn("PROMPT_CONFIGURATION:", result.prompt)
        self.assertLessEqual(len(result.prompt), PromptConfig(strategy="DEPENDENCY_CHANGE").max_prompt_chars)


if __name__ == "__main__":
    unittest.main()
