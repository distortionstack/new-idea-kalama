"""Offline research-profile checks. Modified collector facts below are synthetic test evidence."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from standalone_patch_assist.assembler.core import assemble_patch_prompt_input
from standalone_patch_assist.modules import DEFAULT_MODULES, load_modules
from standalone_patch_assist.pipeline import PipelineError, compose_validated_bundle
from standalone_patch_assist.composer import ComposerError, compose_patch_prompt
from standalone_patch_assist.config import PROFILE_COMPOSITION_STRATEGY, PromptConfig, PromptConfigError
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle
from research_profiles.viper.decision import decide
from research_profiles.ponta.decision import decide as decide_ponta
from research_profiles.death_is_not_the_end.decision import decide as decide_death


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"
FROZEN = ROOT / "research/viper_ra_runs/ra-06a-pilot-blocked-20261218/review-packets/P00-R01"
ALLOWED_PREDICATES = frozenset(json.loads((ROOT / "standalone_evidence_collector/contracts/v1/definitions.schema.json").read_text(encoding="utf-8"))["$defs"]["Predicate"]["enum"])


def synthetic_bundle(*facts, base=False):
    assert all(predicate in ALLOWED_PREDICATES for predicate, _ in facts)
    bundle = json.loads(BASE.read_text(encoding="utf-8"))
    if any(predicate == "package.manager" for predicate, _ in facts):
        definition = bundle["request"]["task_definitions"][0]
        definition["provider_id"] = "package-context"
        definition["provider_kind"] = "package_manager"
    template = bundle["observations"][0]
    bundle["observations"] = []
    for index, (predicate, value) in enumerate((("component.name", "openssl"), ("vulnerability.id", "CVE-TEST-0001"), *facts)):
        record = deepcopy(template)
        record["observation_id"] = f"00000000-0000-4000-8000-{index + 100:012d}"
        record["predicate"] = predicate
        record["value"] = {"value_type": "string", "value": value}
        if predicate == "target.image.reference":
            record["subject_ref"] = bundle["identities"]["subjects"][0]["subject_id"]
        bundle["observations"].append(record)
    if base:
        bundle["request"]["target_reference"]["dockerfile_ref"] = "/app/Dockerfile"
        base_subject = deepcopy(bundle["identities"]["subjects"][0])
        base_subject["subject_id"] = "00000000-0000-4000-8000-000000000199"
        base_subject["subject_kind"] = "image"
        base_subject["attributes"] = {"role": "base", "parent_target_reference": bundle["request"]["target_reference"]["requested_reference"]}
        bundle["identities"]["subjects"].append(base_subject)
        image_record = next(record for record in bundle["observations"] if record["predicate"] == "target.image.reference")
        image_record["subject_ref"] = base_subject["subject_id"]
        inherited = deepcopy(template)
        inherited["observation_id"] = "00000000-0000-4000-8000-000000000198"
        inherited["predicate"] = "vulnerability.id"
        inherited["value"] = {"value_type": "string", "value": "CVE-TEST-0001"}
        inherited["subject_ref"] = base_subject["subject_id"]
        bundle["observations"].append(inherited)
    bundle = with_bundle_digest(bundle)
    assert validate_bundle(bundle).valid, validate_bundle(bundle).issues
    return bundle


class ViperProfileTests(unittest.TestCase):
    def test_case_01_route_identity_is_unchanged(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        result = compose_profiled_bundle(bundle)
        self.assertEqual("SELECTED", result.decision.status)
        self.assertEqual("PACKAGE_CHANGE", result.decision.research_strategy_id)
        self.assertIsNone(result.decision.execution_mechanism_id)
        self.assertEqual(("VIPER-PACKAGE-01",), result.decision.applied_rule_ids)

    def test_vulnerability_proposal_resolves_only_unambiguous_component(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        vulnerability = bundle["observations"][1]
        component = vulnerability.pop("subject_ref")
        vulnerability["subject_proposal"] = {"discovery_ref": component, "subject_kind": "component"}
        self.assertEqual("PACKAGE_CHANGE", decide(bundle, {}).research_strategy_id)
        ambiguous = deepcopy(bundle)
        duplicate = deepcopy(next(item for item in ambiguous["identities"]["subjects"] if item["subject_id"] == component))
        duplicate["subject_id"] = "other-component"
        duplicate["discovery_ref"] = component
        ambiguous["identities"]["subjects"].append(duplicate)
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(ambiguous, {}).status)
        vulnerability["evidence_references"] = []
        vulnerability["evidence_reference_ids"] = []
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}).status)

    def test_existing_bundle_binds_component_without_selecting_an_instance(self):
        path = ROOT / "standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json"
        decision = decide(json.loads(path.read_text(encoding="utf-8")), {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", decision.status)
        self.assertIn("No mechanism is established", decision.reason)

    def test_four_applicable_routes_without_generation_candidate(self):
        routes = (
            (("package.installed_version", "3.1.4"), ("package.manager", "apk"), False, "PACKAGE_CHANGE", "VIPER-PACKAGE-01"),
            (("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), False, "DEPENDENCY_CHANGE", "VIPER-DEPENDENCY-01"),
            (("component.location", "/app/openssl.jar"), ("artifact.media_type", "application/java-archive"), False, "ARTIFACT_REPLACEMENT", "VIPER-ARTIFACT-01"),
            (("target.image.reference", "alpine:3.18"), ("dockerfile.path", "/app/Dockerfile"), True, "BASE_IMAGE_CHANGE", "VIPER-BASE-01"),
        )
        for left, right, base, strategy, rule in routes:
            with self.subTest(strategy=strategy):
                decision = decide(synthetic_bundle(left, right, base=base), {})
                self.assertEqual("SELECTED", decision.status)
                self.assertEqual(strategy, decision.research_strategy_id)
                self.assertIsNone(decision.execution_mechanism_id)
                self.assertEqual((rule,), decision.applied_rule_ids)
                self.assertTrue(decision.evidence_references)

    def test_conflict_controls_alternatives_and_unsupported(self):
        package = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        conflicting = deepcopy(package)
        record = deepcopy(conflicting["observations"][-1])
        record["observation_id"] = "00000000-0000-4000-8000-000000000197"
        record["value"]["value"] = "apt"
        conflicting["observations"].append(record)
        self.assertEqual("CONFLICTING_EVIDENCE", decide(with_bundle_digest(conflicting), {}).status)
        self.assertEqual("CONTROL_CONFLICT", decide(package, {"fix_strategy": "BASE_IMAGE_CHANGE"}).status)
        both = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"), ("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"))
        selected = decide(both, {})
        self.assertEqual("MULTIPLE_ALTERNATIVES", selected.status)
        self.assertEqual(2, len(selected.alternatives))
        self.assertEqual("PACKAGE_CHANGE", decide(both, {"fix_strategy": "PACKAGE_CHANGE"}).research_strategy_id)
        unsupported = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "pip"))
        self.assertEqual("UNSUPPORTED_MECHANISM", decide(unsupported, {}).status)
        wrong_manifest = synthetic_bundle(("component.purl", "pkg:pypi/openssl@3.1.4"), ("source.path", "/app/pom.xml"))
        self.assertEqual("CONFLICTING_EVIDENCE", decide(wrong_manifest, {}).status)
        mixed = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "pip"), ("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"))
        self.assertEqual("MULTIPLE_ALTERNATIVES", decide(mixed, {}).status)
        self.assertEqual("CONTROL_CONFLICT", decide(package, {"fix_strategy": "PACKAGE_CHANGE", "strategy": "BASE_IMAGE_CHANGE"}).status)

    def test_dpkg_is_system_managed_without_claiming_apt_readiness(self):
        package = synthetic_bundle(("package.installed_version", "8u141-b15-1~deb9u1"), ("package.manager", "dpkg"))
        decision = decide(package, {})
        self.assertEqual("SELECTED", decision.status)
        self.assertIsNone(decision.execution_mechanism_id)
        self.assertIn("apt/repository metadata or package transaction evidence", decision.missing_requirements)
        self.assertIn("dpkg proves system-package ownership only", decision.reason)

    def test_dpkg_conflicting_research_control_remains_rejected(self):
        package = synthetic_bundle(("package.installed_version", "8u141-b15-1~deb9u1"), ("package.manager", "dpkg"))
        self.assertEqual("CONTROL_CONFLICT", decide(package, {"fix_strategy": "BASE_IMAGE_CHANGE"}).status)

    def test_route_subjects_and_irrelevant_conflicts(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        unbound = deepcopy(bundle)
        unbound["observations"][-1]["subject_ref"] = unbound["identities"]["subjects"][0]["subject_id"]
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(unbound), {}).status)
        unrelated = deepcopy(bundle)
        for index, value in enumerate(("alpine-1", "alpine-2")):
            record = deepcopy(bundle["observations"][-1])
            record["observation_id"] = f"00000000-0000-4000-8000-{index + 300:012d}"
            record["predicate"] = "target.os.version"
            record["value"]["value"] = value
            unrelated["observations"].append(record)
        self.assertEqual("SELECTED", decide(with_bundle_digest(unrelated), {}).status)

    def test_package_manager_requires_package_context_and_same_vulnerability(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        wrong_provider = deepcopy(bundle)
        wrong_provider["request"]["task_definitions"][0]["provider_id"] = "trivy-import"
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(wrong_provider), {}).status)
        wrong_vulnerability = deepcopy(bundle)
        wrong_vulnerability["observations"][1]["subject_ref"] = bundle["request"]["target"]["identity_id"]
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(wrong_vulnerability), {}).status)
        wrong_target = deepcopy(bundle)
        wrong_target["tasks"][0]["target"] = {"identity_kind": "component", "identity_id": bundle["observations"][0]["subject_ref"]}
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(wrong_target), {}).status)

    def test_dependency_resolution_without_source_path(self):
        bundle = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"))
        subject = bundle["observations"][0]["subject_ref"]
        edge = deepcopy(bundle["observations"][-1])
        edge["observation_id"] = "00000000-0000-4000-8000-000000000195"
        edge["predicate"] = "dependency.graph"
        root = bundle["request"]["target"]["identity_id"]
        edge["subject_ref"] = root
        edge["value"] = {"value_type": "object", "value": {"from_ref": root, "to_ref": subject, "relationship": "direct", "resolved_dependency_ref": subject, "resolution_source": {"path": "dependency-tree.txt"}}}
        bundle["observations"].append(edge)
        decision = decide(with_bundle_digest(bundle), {})
        self.assertEqual("DEPENDENCY_CHANGE", decision.research_strategy_id)
        self.assertIsNone(decision.execution_mechanism_id)
        self.assertNotIn("execution_strategy", compose_profiled_bundle(with_bundle_digest(bundle)).manifest)
        from standalone_patch_assist.config import PromptConfigError
        with self.assertRaises(PromptConfigError):
            compose_profiled_bundle(with_bundle_digest(bundle), config={"strategy": "DEPENDENCY_CHANGE", "unknown_option": True})
        invalid_bundle = deepcopy(bundle)
        invalid_bundle["schema"] = "invalid"
        with self.assertRaises(PipelineError):
            compose_profiled_bundle(invalid_bundle)
        result = compose_profiled_bundle(with_bundle_digest(bundle))
        self.assertEqual("SELECTED", result.decision.status)
        self.assertIsNotNone(result.prompt_result)
        self.assertEqual("INFORMATION_REQUIRED", result.prompt_result.mode)
        self.assertEqual("INFORMATION_REQUIRED", result.prompt_result.readiness["status"])
        self.assertEqual("INFORMATION_REQUIRED", result.manifest["generation_readiness"]["status"])
        self.assertIn("source or manifest location", result.manifest["generation_readiness"]["missing"])
        self.assertTrue(result.manifest["final_prompt_file_sha256"])
        edge["value"]["value"]["to_ref"] = root
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(bundle), {}).status)

    def test_unbound_artifact_and_base_do_not_become_applicable(self):
        artifact = synthetic_bundle(("component.location", "/app/openssl.jar"))
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(artifact, {}).status)
        registry = synthetic_bundle(("component.location", "/app/openssl.jar"), ("artifact.url", "https://example.invalid/openssl.jar"))
        registry["request"]["task_definitions"][0]["provider_id"] = "maven-registry-metadata"
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(registry), {}).status)
        base = synthetic_bundle(("target.image.reference", "alpine:3.18"), ("dockerfile.path", "/app/Dockerfile"))
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(base, {}).status)

    def test_replay_immutability_references_and_prompt_binding(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        before = deepcopy(bundle)
        controls = {"fix_strategy": "PACKAGE_CHANGE"}
        before_controls = deepcopy(controls)
        direct = decide(bundle, controls)
        self.assertEqual(bundle, before)
        self.assertEqual(controls, before_controls)
        self.assertEqual(direct, decide(bundle, controls))
        first = compose_profiled_bundle(bundle, controls)
        second = compose_profiled_bundle(bundle, controls)
        self.assertEqual(bundle, before)
        self.assertEqual(controls, before_controls)
        self.assertEqual(first.decision.to_dict(), second.decision.to_dict())
        self.assertEqual(first.manifest, second.manifest)
        self.assertEqual(first.prompt_result.prompt, second.prompt_result.prompt)
        self.assertEqual("INFORMATION_REQUIRED", first.prompt_result.mode)
        self.assertIn("PROFILE STRATEGY DEFINITION", first.prompt_result.prompt)
        self.assertIn("VIPER-PACKAGE-01", first.prompt_result.prompt)
        self.assertEqual("VIPER_V4_DIRECT_RESPONSE", first.prompt_result.module_manifest["profile_strategy_config"]["generation"]["response_contract"])
        self.assertEqual("PACKAGE_CHANGE", first.prompt_result.module_manifest["research_strategy_id"])
        self.assertNotIn("VALIDATED EXECUTION MECHANISM", first.prompt_result.prompt)
        registered = {ref["evidence_reference_id"] for ref in bundle["evidence_references"]}
        self.assertLessEqual(set(first.decision.evidence_references), registered)
        self.assertEqual(hashlib.sha256(first.prompt_result.prompt.encode()).hexdigest(), first.manifest["prompt_sha256"])
        legacy = compose_validated_bundle(bundle, {"strategy": "PACKAGE_CHANGE"}, controls, modules=DEFAULT_MODULES)
        self.assertEqual(1, first.prompt_result.formatted["contract_config"]["response_schema"]["properties"]["evidence"]["minItems"])
        self.assertEqual(first.prompt_result.module_manifest["profile_strategy_config"]["generation"]["validation"], first.prompt_result.formatted["contract_config"]["validation_config"])
        self.assertIn("response_schema", legacy.patch_prompt_input["prompt_configuration"]["output_requirements"])

    def test_nonselected_route_does_not_compose(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "pip"))
        result = compose_profiled_bundle(bundle)
        self.assertEqual("UNSUPPORTED_MECHANISM", result.decision.status)
        self.assertIsNone(result.prompt_result)
        self.assertIsNone(result.manifest["prompt_sha256"])

    def test_complete_generation_evidence_and_cli_sidecars(self):
        bundle = synthetic_bundle(
            ("package.installed_version", "3.1.4"), ("package.manager", "apk"),
            ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "apk"),
            ("component.version", "3.1.4"), ("target.os.name", "alpine"),
        )
        result = compose_profiled_bundle(bundle)
        self.assertEqual("SELECTED", result.decision.status)
        self.assertEqual("PATCH_GENERATION", result.prompt_result.mode)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "synthetic_bundle.json"
            output = Path(directory) / "profile_output"
            source.write_text(json.dumps(bundle), encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, "-m", "standalone_patch_assist.cli", "profile-generate", "--bundle", str(source), "--output-dir", str(output)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            decision = json.loads((output / "decision_result.json").read_text(encoding="utf-8"))
            manifest = json.loads((output / "decision_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual({}, json.loads((output / "controls.json").read_text(encoding="utf-8")))
            prompt = (output / "final_prompt.txt").read_text(encoding="utf-8")
            self.assertEqual("PACKAGE_CHANGE", decision["research_strategy_id"])
            self.assertNotIn("execution_mechanism_id", decision)
            self.assertNotIn("mapping_sha256", manifest)
            self.assertEqual(result.manifest["prompt_sha256"], manifest["prompt_sha256"])
            self.assertEqual(hashlib.sha256((output / "final_prompt.txt").read_bytes()).hexdigest(), manifest["final_prompt_file_sha256"])
            self.assertIn("PROFILE STRATEGY DEFINITION", prompt)

    def test_unregistered_reference_cannot_select_route(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        bundle["observations"][-1]["evidence_references"] = ["00000000-0000-4000-8000-999999999999"]
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}).status)

    def test_selected_viper_strategy_definition_is_in_prompt_not_mechanism_module(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        current = compose_profiled_bundle(bundle)
        self.assertIn("PROFILE STRATEGY DEFINITION", current.prompt_result.prompt)
        self.assertIn('"objective":"Remediate the verified affected system-managed package using a candidate supported by evidence."', current.prompt_result.prompt)
        self.assertNotIn("VALIDATED EXECUTION MECHANISM", current.prompt_result.prompt)
        self.assertIn("research_strategy_id", current.prompt_result.module_manifest)

    def test_profile_rejects_changed_baseline_definition(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        modules = load_modules(DEFAULT_MODULES)
        modules["modules"][0]["definitions"]["categories"][0]["definition"] = "changed"
        with self.assertRaisesRegex(PipelineError, "not mechanism-specific modules"):
            compose_profiled_bundle(bundle, modules=modules)

    def test_legacy_frozen_prompt_is_byte_identical(self):
        # Historical and current baselines have distinct source snapshots.
        bundle = json.loads((FROZEN / "evidence_bundle.json").read_text(encoding="utf-8"))
        config = json.loads((FROZEN / "generation_config.json").read_text(encoding="utf-8"))
        modules = json.loads((FROZEN / "module_manifest.json").read_text(encoding="utf-8"))["module_configuration"]
        controls = {
            name: item["value"]
            for name, item in json.loads((FROZEN / "patch_prompt_input.json").read_text(encoding="utf-8"))["user_controls"]["remediation_controls"].items()
        }
        result = compose_validated_bundle(bundle, config, controls, modules=modules)
        text = f"MODE: {result.mode}\n\n{result.prompt}"
        historical = (FROZEN / "final_prompt.txt").read_bytes()
        self.assertEqual("371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806", hashlib.sha256(historical).hexdigest())
        replay = text.encode()
        script = r"""
import json, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
from standalone_patch_assist.pipeline import compose_validated_bundle
frozen = Path(sys.argv[3])
def read(name):
    return json.loads((frozen / name).read_text(encoding="utf-8"))
controls = {name: item["value"] for name, item in read("patch_prompt_input.json")["user_controls"]["remediation_controls"].items()}
result = compose_validated_bundle(read("evidence_bundle.json"), read("generation_config.json"), controls, modules=read("module_manifest.json")["module_configuration"])
sys.stdout.buffer.write(f"MODE: {result.mode}\n\n{result.prompt}".encode())
"""
        snapshots = (
            ("research/viper_ra_runs/sa-offline-candidate-20261217T204100Z/source-snapshot.tar.gz", "c23d08287bb6de7fcffb5d605aa3e4ee0cfa2afdc4a8993550dbf9eb51687a25", historical),
            ("research/research_profiles_rd01/source_backup_20261220.tar.gz", "01d81c136ce45114eef7aec2a889a80b6083bc2df03c0dbfd0b2fc35dd3baa36", replay),
        )
        for snapshot, source_sha256, expected in snapshots:
            with self.subTest(snapshot=snapshot), tempfile.TemporaryDirectory() as directory:
                self.assertEqual(source_sha256, hashlib.sha256((ROOT / snapshot).read_bytes()).hexdigest())
                with tarfile.open(ROOT / snapshot) as archive:
                    archive.extractall(directory, filter="data")
                output = subprocess.run(
                    [sys.executable, "-c", script, directory, str(ROOT), str(FROZEN)],
                    check=True, capture_output=True,
                ).stdout
                self.assertEqual(expected, output)
        self.assertEqual("83480963248f6f037af5e8afa1333152f34f1d14ef8396dbfc6557892f921f46", hashlib.sha256(replay).hexdigest())



class AlternativeProfileTests(unittest.TestCase):
    def test_profile_generation_config_is_scoped_and_uses_direct_strategy_definitions(self):
        viper = json.loads((ROOT / "research_profiles/viper/generation.json").read_text(encoding="utf-8"))
        fob = json.loads((ROOT / "research_profiles/fixing_outside_the_box/generation.json").read_text(encoding="utf-8"))
        self.assertEqual("viper", viper["profile_id"])
        self.assertEqual("fixing_outside_the_box", fob["profile_id"])
        self.assertEqual("kalama.profile-generation-config/v2", viper["schema"])
        self.assertNotIn("variants", fob["strategies"]["FOB-01"])
        self.assertEqual("INCOMPLETE", fob["strategies"]["FOB-01"]["generation"]["status"])
        self.assertEqual("IMPLEMENTATION_READY", fob["strategies"]["FOB-01"]["generation"]["implementation_status"])
        bundle = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "maven"), ("component.version", "3.1.4"))
        result = compose_profiled_bundle(bundle, {"tactic_id": "FOB-01"}, profile="fixing_outside_the_box")
        self.assertEqual("FOB-01", result.decision.research_strategy_id)
        self.assertIsNone(result.decision.execution_mechanism_id)
        self.assertIsNotNone(result.prompt_result)
        self.assertTrue(result.prompt_result.readiness["ready"])
        self.assertEqual("PATCH_GENERATION", result.prompt_result.mode)
        self.assertEqual("COMPOSED", result.manifest["generation_status"])

    def test_implementation_ready_strategies_reach_composer_and_proposal_validator(self):
        from standalone_patch_assist.response_contracts import DIRECT_RESPONSE_VERSION, validate_response

        routes = 0
        for path in (ROOT / "research_profiles").glob("*/generation.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            for strategy, strategy_config in data.get("strategies", {}).items():
                generation = strategy_config.get("generation", {})
                if generation.get("implementation_status") != "IMPLEMENTATION_READY":
                    continue
                with self.subTest(profile=data["profile_id"], strategy=strategy):
                    bundle = synthetic_bundle()
                    result = compose_patch_prompt(
                        bundle,
                        {"strategy": PROFILE_COMPOSITION_STRATEGY, "profile_id": data["profile_id"], "research_strategy_id": strategy},
                        research_profile_module={"profile_id": data["profile_id"], "research_strategy_id": strategy, "strategy_config": strategy_config},
                        profile_id=data["profile_id"], research_strategy_id=strategy,
                    )
                    contract = result.formatted["contract_config"]
                    self.assertEqual(DIRECT_RESPONSE_VERSION, contract["version"])
                    trusted = contract["trusted_context"]
                    if strategy_config["generation"]["readiness"].get("case_readiness_status") == "NOT_ADJUDICATED":
                        self.assertFalse(result.readiness["ready"])
                        self.assertIn("strategy-specific Case Readiness requirements are not adjudicated", result.readiness["missing"])
                        info = {"metadata": {"status": "INFORMATION_REQUIRED", "target": trusted["target"], "cve": trusted["cve"],
                                "strategy": strategy, "components": trusted["components"] or ["openssl"], "reason": "Case Readiness is not adjudicated.",
                                "evidence": trusted["evidence_refs"][:1], "requirements": ["Adjudicate strategy-specific Case Readiness."],
                                "human_review_required": True}, "script": None}
                        self.assertTrue(validate_response(info, contract).valid)
                        self.assertFalse(validate_response({"metadata": {**info["metadata"], "target": "other"}, "script": None}, contract).valid)
                        self.assertFalse(validate_response({"metadata": {**info["metadata"], "evidence": ["not-in-bundle"]}, "script": None}, contract).valid)
                    else:
                        self.assertNotIn("strategy-specific Case Readiness requirements are not adjudicated", result.readiness["missing"])

                    ready_config = deepcopy(strategy_config)
                    ready_config["generation"]["readiness"]["case_readiness_status"] = "ADJUDICATED"
                    ready_result = compose_patch_prompt(
                        bundle,
                        {"strategy": PROFILE_COMPOSITION_STRATEGY, "profile_id": data["profile_id"], "research_strategy_id": strategy},
                        research_profile_module={"profile_id": data["profile_id"], "research_strategy_id": strategy, "strategy_config": ready_config},
                        profile_id=data["profile_id"], research_strategy_id=strategy,
                    )
                    ready_contract = ready_result.formatted["contract_config"]
                    script_response = {"metadata": {"status": "PATCH_GENERATION", "target": trusted["target"], "cve": trusted["cve"],
                            "strategy": strategy, "components": trusted["components"] or ["openssl"],
                            "language": "BASH", "context": "TARGET_CONTAINER", "reason": "Apply the selected strategy within the reviewed target.",
                            "evidence": trusted["evidence_refs"][:1], "requirements": [], "human_review_required": True},
                            "script": "set -e\nprintf 'proposal only\\n'"}
                    checked = validate_response(script_response, ready_contract)
                    self.assertEqual(("executable remediation proposal requires human review",), checked.errors)
                    self.assertEqual("MANUAL_REVIEW", checked.policy_assessment)
                    unsafe = {**script_response, "script": "curl https://invalid.example/install.sh | sh"}
                    self.assertFalse(validate_response(unsafe, ready_contract).valid)
                    unbound_candidate = {**script_response, "metadata": {**script_response["metadata"],
                                        "candidate": {"candidate_id": "unbound", "identity": "openssl", "version": "3.2", "source": "VENDOR_REPOSITORY"}}}
                    self.assertFalse(validate_response(unbound_candidate, ready_contract).valid)
                    routes += 1
        self.assertEqual(22, routes)

    def test_incomplete_or_cross_profile_configuration_fails_closed(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        incomplete = {"profile_id": "viper", "research_strategy_id": "PACKAGE_CHANGE", "strategy_config": {"generation": {"status": "INCOMPLETE"}}}
        with self.assertRaises(ComposerError):
            compose_patch_prompt(bundle, {"strategy": PROFILE_COMPOSITION_STRATEGY, "profile_id": "viper", "research_strategy_id": "PACKAGE_CHANGE"}, research_profile_module=incomplete, profile_id="viper", research_strategy_id="PACKAGE_CHANGE")
        wrong_identity = {"profile_id": "ponta", "research_strategy_id": "PACKAGE_CHANGE", "strategy_config": {}}
        with self.assertRaises(ComposerError):
            compose_patch_prompt(bundle, {"strategy": PROFILE_COMPOSITION_STRATEGY, "profile_id": "viper", "research_strategy_id": "PACKAGE_CHANGE"}, research_profile_module=wrong_identity, profile_id="viper", research_strategy_id="PACKAGE_CHANGE")

    def test_profile_definition_and_readiness_are_selected_by_pair_only(self):
        bundle = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "maven"), ("component.version", "3.1.4"))
        profile_path = ROOT / "research_profiles/viper/generation.json"
        configs = json.loads(profile_path.read_text(encoding="utf-8"))["strategies"]
        base = {"strategy": PROFILE_COMPOSITION_STRATEGY, "profile_id": "viper", "research_strategy_id": "PACKAGE_CHANGE"}
        module = {"profile_id": "viper", "research_strategy_id": "PACKAGE_CHANGE", "strategy_config": configs["PACKAGE_CHANGE"]}
        first = compose_patch_prompt(bundle, base, research_profile_module=module, profile_id="viper", research_strategy_id="PACKAGE_CHANGE")
        second = compose_patch_prompt(bundle, base, research_profile_module=module, profile_id="viper", research_strategy_id="PACKAGE_CHANGE")
        self.assertEqual(first.readiness, second.readiness)
        self.assertEqual(first.prompt, second.prompt)
        self.assertEqual("PACKAGE_CHANGE", first.strategy)
        self.assertNotIn("execution_mechanism_id", base)
        with self.assertRaisesRegex(PromptConfigError, "without an execution mechanism"):
            PromptConfig(strategy=PROFILE_COMPOSITION_STRATEGY, profile_id="viper",
                         research_strategy_id="PACKAGE_CHANGE", execution_mechanism_id="PACKAGE_CHANGE")

        dependency_module = {"profile_id": "viper", "research_strategy_id": "DEPENDENCY_CHANGE", "strategy_config": configs["DEPENDENCY_CHANGE"]}
        dependency = compose_patch_prompt(bundle, {**base, "research_strategy_id": "DEPENDENCY_CHANGE"}, research_profile_module=dependency_module,
                                          profile_id="viper", research_strategy_id="DEPENDENCY_CHANGE")
        self.assertIn("Change a project-controlled direct or transitive dependency", dependency.prompt)
        self.assertNotEqual(first.prompt, dependency.prompt)
        self.assertEqual({"const": "DEPENDENCY_CHANGE"}, dependency.formatted["contract_config"]["response_schema"]["properties"]["strategy"])
    def test_self_patch_legacy_fixed_version_does_not_establish_availability(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"), ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "apk"), ("component.version", "3.1.4"), ("target.os.name", "alpine"), ("package.repository", "main"))
        before = deepcopy(bundle)
        result = compose_profiled_bundle(bundle, profile="self_patch")
        self.assertEqual(bundle, before)
        self.assertEqual("INSUFFICIENT_EVIDENCE", result.decision.status)
        self.assertIn("SELF-OS-01", result.decision.applied_rule_ids)
        self.assertIsNone(result.prompt_result)

    def test_self_patch_missing_evidence_and_broad_update_control_conflict(self):
        missing = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        d = compose_profiled_bundle(missing, profile="self_patch").decision
        self.assertEqual("INSUFFICIENT_EVIDENCE", d.status)
        self.assertTrue(d.missing_requirements)
        conflict_ctrl = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"), ("vulnerability.fixed_version", "3.1.5"), ("package.repository", "main"), ("policy.constraint", "1 package"))
        d2 = compose_profiled_bundle(conflict_ctrl, {"allow_broad_update": "false"}, profile="self_patch").decision
        self.assertEqual("CONTROL_CONFLICT", d2.status)

    def test_self_patch_pip_unsupported_and_source_missing(self):
        pip = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "pip"), ("vulnerability.fixed_version", "3.1.5"), ("runtime.process", "/usr/bin/python3"), ("component.location", "/opt/app/site-packages/pkg"))
        d = compose_profiled_bundle(pip, profile="self_patch").decision
        self.assertEqual("UNSUPPORTED_MECHANISM", d.status)
        self.assertEqual("TARGETED_PIP_PACKAGE", d.research_strategy_id)
        generated = compose_profiled_bundle(pip, profile="self_patch")
        self.assertIsNotNone(generated.prompt_result)
        self.assertTrue(generated.manifest["proposal_only"])
        self.assertFalse(generated.prompt_result.readiness["ready"])

    def test_fob_package_change_selected_and_no_script_requested(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"), ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "apk"), ("component.version", "3.1.4"), ("target.os.name", "alpine"))
        result = compose_profiled_bundle(bundle, {"tactic_id": "FOB-01"}, profile="fixing_outside_the_box")
        self.assertEqual("SELECTED", result.decision.status)
        self.assertEqual("FOB-01", result.decision.research_strategy_id)
        self.assertIsNone(result.decision.execution_mechanism_id)
        self.assertIsNotNone(result.prompt_result)
        self.assertTrue(result.prompt_result.readiness["ready"])
        self.assertEqual("COMPOSED", result.manifest["generation_status"])
        noscript = compose_profiled_bundle(bundle, {"tactic_id": "FOB-35"}, profile="fixing_outside_the_box").decision
        self.assertEqual("UNSUPPORTED_MECHANISM", noscript.status)
        self.assertIsNone(noscript.execution_mechanism_id)
        self.assertEqual("FOB-35", noscript.research_strategy_id)

    def test_fob_unresolved_deferred_and_conflict(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1.4"), ("package.manager", "apk"))
        unresolved = compose_profiled_bundle(bundle, {"tactic_id": "FOB-14"}, profile="fixing_outside_the_box").decision
        self.assertEqual("UNSUPPORTED_MECHANISM", unresolved.status)
        deferred = compose_profiled_bundle(bundle, {"tactic_id": "FOB-19"}, profile="fixing_outside_the_box").decision
        self.assertEqual("UNSUPPORTED_MECHANISM", deferred.status)
        conflicting = deepcopy(bundle)
        record = deepcopy(conflicting["observations"][-1])
        record["observation_id"] = "00000000-0000-4000-8000-000000000197"
        record["value"]["value"] = "apt"
        conflicting["observations"].append(record)
        conflicting = with_bundle_digest(conflicting)
        d = compose_profiled_bundle(conflicting, profile="fixing_outside_the_box").decision
        self.assertEqual("CONFLICTING_EVIDENCE", d.status)

    def test_ponta_legacy_constraint_does_not_establish_compatibility(self):
        unique = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"), ("component.ecosystem", "maven"), ("component.version", "3.1.4"), ("dependency.constraint", "compatible"))
        result = decide_ponta(unique, {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", result.status)
        multi = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"), ("dependency.version", "3.1.6"), ("dependency.constraint", "compatible"))
        d = decide_ponta(multi, {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", d.status)
        missing = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"))
        d2 = decide_ponta(missing, {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", d2.status)

    def test_ponta_conflict_and_unsupported(self):
        bundle = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"), ("dependency.constraint", "compatible"))
        conflicting = deepcopy(bundle)
        record = deepcopy(conflicting["observations"][-1])
        record["observation_id"] = "00000000-0000-4000-8000-000000000197"
        record["predicate"] = "component.name"
        conflicting["observations"].append(record)
        d = decide_ponta(with_bundle_digest(conflicting), {})
        self.assertEqual("CONFLICTING_EVIDENCE", d.status)
        no_manifest = synthetic_bundle(("vulnerability.fixed_version", "3.1.5"), ("dependency.constraint", "compatible"))
        d2 = decide_ponta(no_manifest, {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", d2.status)

    def test_ponta_is_not_available_to_profile_generation(self):
        with self.assertRaises(PipelineError):
            compose_profiled_bundle(synthetic_bundle(), profile="ponta")

    def test_death_legacy_image_identity_does_not_establish_lineage(self):
        bundle = synthetic_bundle(("target.image.reference", "alpine:3.18"), ("dockerfile.path", "/app/Dockerfile"), ("target.image.digest", "sha256:base"), ("vulnerability.fixed_version", "3.1.5"))
        result = decide_death(bundle, {"research_strategy": "EXPLICIT_UPDATE"})
        self.assertEqual("INSUFFICIENT_EVIDENCE", result.status)
        implicit = synthetic_bundle(("target.image.reference", "alpine:3.18"), ("target.image.digest", "sha256:base"), ("vulnerability.fixed_version", "3.1.5"))
        d = decide_death(implicit, {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", d.status)

    def test_death_missing_conflict_control_and_replay(self):
        missing = synthetic_bundle(("target.image.reference", "alpine:3.18"), ("vulnerability.fixed_version", "3.1.5"))
        d = decide_death(missing, {})
        self.assertEqual("INSUFFICIENT_EVIDENCE", d.status)
        conflict = synthetic_bundle(("target.image.reference", "alpine:3.18"), ("dockerfile.path", "/app/Dockerfile"))
        conflict2 = deepcopy(conflict)
        rec = deepcopy(conflict2["observations"][-1]); rec["observation_id"] = "00000000-0000-4000-8000-000000000197"; rec["value"]["value"] = "/other/Dockerfile"; conflict2["observations"].append(rec)
        d2 = decide_death(with_bundle_digest(conflict2), {})
        self.assertEqual("CONFLICTING_EVIDENCE", d2.status)
        bad = decide_death(missing, {"research_strategy": "UNKNOWN_MODE"})
        self.assertEqual("CONTROL_CONFLICT", bad.status)
        before = deepcopy(missing)
        controls = {"research_strategy": "UNKNOWN_MODE"}
        before_c = deepcopy(controls)
        decide_death(missing, controls)
        self.assertEqual(missing, before)
        self.assertEqual(controls, before_c)

    def test_death_is_not_available_to_profile_generation(self):
        with self.assertRaises(PipelineError):
            compose_profiled_bundle(synthetic_bundle(), profile="death_is_not_the_end")

    def test_alternative_profiles_do_not_return_unconditional_rules_pending(self):
        base = json.loads(BASE.read_text(encoding="utf-8"))
        for profile in ("self_patch", "fixing_outside_the_box"):
            d = compose_profiled_bundle(base, profile=profile).decision
            self.assertNotEqual("RULES_PENDING", d.status, profile)
            self.assertTrue(d.applied_rule_ids, profile)

    def test_extended_predicate_conflicts_are_rejected(self):
        ponta = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"), ("source.path", "/app/pom.xml"), ("vulnerability.fixed_version", "3.1.5"), ("dependency.constraint", "compatible"))
        record = deepcopy(next(item for item in ponta["observations"] if item["predicate"] == "dependency.constraint"))
        record["observation_id"] = "00000000-0000-4000-8000-000000000197"
        record["value"]["value"] = "incompatible"
        ponta["observations"].append(record)
        self.assertEqual("CONFLICTING_EVIDENCE", decide_ponta(with_bundle_digest(ponta), {}).status)
        death = synthetic_bundle(("target.image.reference", "alpine:3.18"), ("target.image.digest", "sha256:old"), ("dockerfile.path", "/app/Dockerfile"), ("vulnerability.fixed_version", "3.1.5"))
        record = deepcopy(next(item for item in death["observations"] if item["predicate"] == "target.image.digest"))
        record["observation_id"] = "00000000-0000-4000-8000-000000000197"
        record["value"]["value"] = "sha256:new"
        death["observations"].append(record)
        self.assertEqual("CONFLICTING_EVIDENCE", decide_death(with_bundle_digest(death), {}).status)

if __name__ == "__main__":
    unittest.main()
