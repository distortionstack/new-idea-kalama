import json
from pathlib import Path
import unittest
from unittest.mock import patch

from standalone_patch_assist.profile_pipeline import compose_profiled_bundle
from standalone_patch_assist.pipeline import PipelineError
from standalone_patch_assist.profile_pipeline import write_profiled_outputs
from standalone_patch_assist.response_contracts import build_direct_response_contract, validate_response
from test_profile_pipeline import synthetic_bundle


class ZeroShotProfileTests(unittest.TestCase):
    def test_direct_route_uses_declared_strategy_and_prompt_without_decision(self):
        bundle = synthetic_bundle(("source.path", "/src/vulnerable.c"))
        with patch("research_profiles.viper.decision.decide", side_effect=AssertionError("decision invoked")):
            result = compose_profiled_bundle(bundle, profile="zero_shot_vulnerability_repair")
        self.assertEqual("ZERO_SHOT_CODE_REPAIR", result.decision.research_strategy_id)
        self.assertIsNone(result.decision.execution_mechanism_id)
        template = (Path(__file__).resolve().parents[2] / "research_profiles/zero_shot_vulnerability_repair/prompt.md").read_text()
        self.assertIn("# Zero-Shot Context-Aware Vulnerability Repair", result.prompt_result.prompt)
        self.assertIn('"source.path"', result.prompt_result.prompt)
        self.assertNotIn("{{EVIDENCE_BUNDLE}}", result.prompt_result.prompt)
        self.assertTrue(template.startswith("# Zero-Shot"))
        self.assertIn("## Repair task", template)
        self.assertIn("## Evidence use", template)
        self.assertIn("## Output and safety", template)

    def test_missing_code_context_is_information_required(self):
        result = compose_profiled_bundle(synthetic_bundle(), profile="zero_shot_vulnerability_repair")
        self.assertEqual("INFORMATION_REQUIRED", result.prompt_result.mode)
        self.assertIn('"status": {"const": "INFORMATION_REQUIRED"}', result.prompt_result.prompt)
        contract = result.manifest["response_contract"]
        executable = {"metadata": {"status": "PATCH_GENERATION", "target": "alpine:3.19", "cve": "CVE-TEST-0001", "strategy": "ZERO_SHOT_CODE_REPAIR", "components": ["openssl"], "candidate": {"candidate_id": "c1", "identity": "openssl", "version": "3", "source": "VENDOR_REPOSITORY"}, "language": "PYTHON", "context": "BUILD_CONTEXT", "reason": "Repair.", "evidence": [contract["trusted_context"]["evidence_refs"][0]], "requirements": [], "human_review_required": True}, "script": "print('repair')"}
        self.assertFalse(validate_response(executable, contract).valid)
        bypassed_schema = dict(contract, response_schema={**contract["response_schema"], "properties": {**contract["response_schema"]["properties"], "status": {"enum": ["PATCH_GENERATION", "INFORMATION_REQUIRED"]}}})
        self.assertFalse(validate_response(executable, bypassed_schema).valid)

    def test_executable_candidate_without_verified_evidence_fails_closed(self):
        config_path = Path(__file__).resolve().parents[2] / "research_profiles/zero_shot_vulnerability_repair/generation.json"
        validation = json.loads(config_path.read_text())["validation"]
        contract = build_direct_response_contract("ZERO_SHOT_CODE_REPAIR", "unknown", {"fix_strategy": "ZERO_SHOT_CODE_REPAIR"}, "PATCH_GENERATION", validation_config=validation)
        contract["trusted_context"] = {"target": "target", "cve": "CVE-1", "components": ["comp"], "evidence_refs": ["E1"], "candidates": []}
        response = {"metadata": {"status": "PATCH_GENERATION", "target": "target", "cve": "CVE-1", "strategy": "ZERO_SHOT_CODE_REPAIR", "components": ["comp"], "candidate": {"candidate_id": "c1", "identity": "comp", "version": "2", "source": "VENDOR_REPOSITORY"}, "language": "PYTHON", "context": "BUILD_CONTEXT", "reason": "Repair.", "evidence": ["E1"], "requirements": [], "human_review_required": True}, "script": "print('repair')"}
        result = validate_response(response, contract)
        self.assertFalse(result.valid)
        self.assertTrue(any("verified evidence identity" in error for error in result.errors))

    def test_candidate_version_uses_one_verified_identity_shape(self):
        validation = json.loads((Path(__file__).resolve().parents[2] / "research_profiles/zero_shot_vulnerability_repair/generation.json").read_text())["validation"]
        base = build_direct_response_contract("ZERO_SHOT_CODE_REPAIR", "unknown", {"fix_strategy": "ZERO_SHOT_CODE_REPAIR"}, "PATCH_GENERATION", validation_config=validation)
        base["trusted_context"] = {"target": "target", "cve": "CVE-1", "components": ["openssl"], "evidence_refs": ["E1"], "candidates": [{"candidate_id": "c1", "identity_state": "VERIFIED", "provenance_refs": ["E1"], "display_name": "openssl", "name": "openssl", "version": "3.2", "attributes": {"name": "openssl", "version": "3.2"}}]}
        metadata = {"status": "PATCH_GENERATION", "target": "target", "cve": "CVE-1", "strategy": "ZERO_SHOT_CODE_REPAIR", "components": ["openssl"], "candidate": {"candidate_id": "c1", "identity": "openssl", "version": "3.2", "source": "VENDOR_REPOSITORY"}, "language": "PYTHON", "context": "BUILD_CONTEXT", "reason": "Repair.", "evidence": ["E1"], "requirements": [], "human_review_required": True}
        accepted = validate_response({"metadata": metadata, "script": "print('openssl')"}, base)
        self.assertFalse(any("candidate" in error for error in accepted.errors))
        self.assertEqual("MANUAL_REVIEW", accepted.policy_assessment)
        for candidate, version in (({k: v for k, v in base["trusted_context"]["candidates"][0].items() if k != "version"}, "3.2"),
                                   ({**base["trusted_context"]["candidates"][0], "version": "3.1"}, "3.2"),
                                   ({**base["trusted_context"]["candidates"][0], "identity_state": "UNVERIFIED"}, "3.2"),
                                   (base["trusted_context"]["candidates"][0], "3.1")):
            contract = {**base, "trusted_context": {**base["trusted_context"], "candidates": [candidate]}}
            response = {"metadata": {**metadata, "candidate": {**metadata["candidate"], "version": version}}, "script": "print('openssl')"}
            result = validate_response(response, contract)
            self.assertFalse(result.valid)
            self.assertTrue(any("candidate" in error for error in result.errors), result.errors)

    def test_v4_validator_is_bound_to_zero_shot_identity_and_evidence(self):
        bundle = synthetic_bundle(("source.path", "/src/vulnerable.c"))
        result = compose_profiled_bundle(bundle, profile="zero_shot_vulnerability_repair")
        contract = result.manifest["response_contract"]
        self.assertEqual("ZERO_SHOT_CODE_REPAIR", contract["strategy"])
        response = {"metadata": {"status": "INFORMATION_REQUIRED", "reason": "Need context.", "evidence": [contract["trusted_context"]["evidence_refs"][0]], "strategy": "ZERO_SHOT_CODE_REPAIR", "target": "alpine:3.19", "cve": "CVE-TEST-0001", "components": ["openssl"], "requirements": ["source code"], "human_review_required": True}, "script": None}
        self.assertTrue(validate_response(response, contract).valid)
        wrong_identity = {"metadata": {**response["metadata"], "target": "other:latest"}, "script": None}
        self.assertFalse(validate_response(wrong_identity, contract).valid)
        wrong_evidence = {"metadata": {**response["metadata"], "evidence": ["unknown-ref"]}, "script": None}
        self.assertFalse(validate_response(wrong_evidence, contract).valid)

    def test_pipeline_writes_complete_direct_artifacts(self):
        bundle = synthetic_bundle(("source.path", "/src/vulnerable.c"))
        result = compose_profiled_bundle(bundle, profile="zero_shot_vulnerability_repair")
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            paths = write_profiled_outputs(directory, bundle, result)
            self.assertTrue({"final_prompt.txt", "patch_prompt_input.json", "readiness.json", "evidence_coverage.json", "response_schema.json", "generation_config.json"}.issubset(paths))

    def test_invalid_profile_config_fails_closed(self):
        path = Path(__file__).resolve().parents[2] / "research_profiles/zero_shot_vulnerability_repair/generation.json"
        data = json.loads(path.read_text())
        with patch("standalone_patch_assist.profile_pipeline._PROFILE_ROOT", path.parents[1]):
            bad = dict(data, profile_id="wrong")
            bundle = synthetic_bundle()
            with patch("standalone_patch_assist.profile_pipeline.json.loads", return_value=bad):
                with self.assertRaises(PipelineError):
                    compose_profiled_bundle(bundle, profile="zero_shot_vulnerability_repair")

    def test_unknown_profile_does_not_fallback(self):
        with self.assertRaises(PipelineError):
            compose_profiled_bundle(synthetic_bundle(), profile="unknown_profile")

    def test_profile_decision_keeps_research_strategy_without_mechanism_mapping(self):
        result = compose_profiled_bundle(synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk")))
        self.assertEqual("PACKAGE_CHANGE", result.decision.research_strategy_id)
        self.assertIsNone(result.decision.execution_mechanism_id)
        self.assertNotIn("execution_strategy", result.manifest)
        self.assertNotIn("mapping_sha256", result.manifest)


if __name__ == "__main__":
    unittest.main()
