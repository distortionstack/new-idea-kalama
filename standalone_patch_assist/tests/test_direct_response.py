"""Synthetic proposal fixtures; no commands are executed."""
import json
from pathlib import Path
import unittest
from standalone_patch_assist.response_contracts import build_direct_response_contract, parse_compact_response, validate_response


class DirectResponseTests(unittest.TestCase):
    def setUp(self):
        self.scripts = {
            'PACKAGE_CHANGE': 'set -e\napt-get update\napt-get install example=2',
            'DEPENDENCY_CHANGE': 'set -e\nsed -i s/example:1/example:2/ pom.xml\nmvn package',
            'ARTIFACT_REPLACEMENT': 'cp replacement.jar /app/example.jar',
            'BASE_IMAGE_CHANGE': "set -e\nsed -i 's/FROM old/FROM example/' Dockerfile\ndocker build .",
        }

    def proposal(self, strategy):
        source = {'PACKAGE_CHANGE': 'PACKAGE_REPOSITORY', 'DEPENDENCY_CHANGE': 'MAVEN_REGISTRY', 'ARTIFACT_REPLACEMENT': 'LOCAL_ARTIFACT', 'BASE_IMAGE_CHANGE': 'BASE_IMAGE_REGISTRY'}[strategy]
        origin = {'PACKAGE_CHANGE': 'OS_PACKAGE', 'DEPENDENCY_CHANGE': 'SOURCE_MANIFEST', 'ARTIFACT_REPLACEMENT': 'ARTIFACT', 'BASE_IMAGE_CHANGE': 'BASE_IMAGE'}[strategy]
        contract = build_direct_response_contract(strategy, 'unknown', {'fix_strategy': strategy, 'component_origin': origin, 'fix_source': source, 'fix_selection_policy': 'MINIMUM_FIXED'}, 'PATCH_GENERATION')
        contract['trusted_context'] = {'target': 'image:1', 'cve': 'CVE-2020-0001', 'components': ['example'], 'evidence_refs': ['E01']}
        context = {'PACKAGE_CHANGE': 'TARGET_CONTAINER', 'DEPENDENCY_CHANGE': 'MAVEN_PROJECT', 'ARTIFACT_REPLACEMENT': 'TARGET_CONTAINER', 'BASE_IMAGE_CHANGE': 'BUILD_CONTEXT'}[strategy]
        metadata = {'status': 'CONDITIONAL_PATCH_GENERATION', 'target': 'image:1', 'cve': 'CVE-2020-0001', 'strategy': strategy, 'components': ['example'], 'candidate': {'identity': 'example', 'version': '2', 'source': source}, 'language': 'POSIX_SH', 'context': context, 'reason': 'Fixed candidate.', 'evidence': ['E01'], 'requirements': ['Repository access required']}
        return contract, metadata

    def test_minimal_scripts_and_missing_steps(self):
        for strategy, script in self.scripts.items():
            with self.subTest(strategy=strategy):
                contract, metadata = self.proposal(strategy)
                parsed = parse_compact_response('```json\n' + json.dumps(metadata) + '\n```\n```sh\n' + script + '\n```')
                self.assertEqual(script, parsed['script'])
                result = validate_response(parsed, contract)
                self.assertTrue(result.valid, result.errors)
                missing = validate_response({'metadata': metadata, 'script': 'echo no-op'}, contract)
                self.assertFalse(missing.valid)
                self.assertEqual('VIOLATED', missing.policy_assessment)

    def test_mismatch_refs_states_and_failure_propagation(self):
        contract, metadata = self.proposal('PACKAGE_CHANGE')
        for key, value in [('target', 'other'), ('cve', 'wrong'), ('components', ['other']), ('strategy', 'BASE_IMAGE_CHANGE'), ('evidence', ['E01 description'])]:
            bad = dict(metadata, **{key: value})
            self.assertFalse(validate_response({'metadata': bad, 'script': self.scripts['PACKAGE_CHANGE']}, contract).valid)
        for state in ('INFORMATION_REQUIRED', 'NO_APPLICABLE_FIX'):
            nonexec = dict(metadata, status=state)
            del nonexec['candidate']
            self.assertTrue(validate_response({'metadata': nonexec, 'script': None}, contract).valid)
            self.assertFalse(validate_response({'metadata': nonexec, 'script': 'echo x'}, contract).valid)
        self.assertTrue(validate_response({'metadata': dict(metadata, status='PATCH_GENERATION'), 'script': 'apt-get install example'}, contract).valid)
        self.assertEqual('MANUAL_REVIEW', validate_response({'metadata': metadata, 'script': 'apt-get update\napt-get install example'}, contract).policy_assessment)
        self.assertFalse(validate_response({'metadata': metadata, 'script': 'apt-get update'}, contract).valid)
        self.assertEqual('VIOLATED', validate_response({'metadata': metadata, 'script': 'apt-get install unrelated-package'}, contract).policy_assessment)
        for unsafe in ('set -e\napt-get install example || echo failed', 'set -e\nset +e\napt-get install example\ntrue', 'set -e\napt-get install example | cat', 'set -e\napt-get install example &', 'set -e\n! apt-get install example'):
            self.assertEqual('MANUAL_REVIEW', validate_response({'metadata': metadata, 'script': unsafe}, contract).policy_assessment)
        self.assertFalse(validate_response({'metadata': dict(metadata, requirements=[]), 'script': self.scripts['PACKAGE_CHANGE']}, contract).valid)
        self.assertFalse(validate_response({'metadata': dict(metadata, reason='One. Two. Three. Four.'), 'script': self.scripts['PACKAGE_CHANGE']}, contract).valid)
        self.assertFalse(validate_response({'metadata': metadata, 'script': 'if then'}, contract).valid)
        self.assertEqual('MANUAL_REVIEW', validate_response({'metadata': metadata, 'script': 'custom-remediate example'}, contract).policy_assessment)
        dependency, dep_metadata = self.proposal('DEPENDENCY_CHANGE')
        unknown_edit = 'set -e\nawk update pom.xml > output\nmvn package'
        self.assertEqual('MANUAL_REVIEW', validate_response({'metadata': dep_metadata, 'script': unknown_edit}, dependency).policy_assessment)

    def test_universal_does_not_require_mechanism_controls_and_keeps_manual_review(self):
        controls = {'fix_strategy': 'UNIVERSAL_STRATEGY'}
        contract = build_direct_response_contract('UNIVERSAL_STRATEGY', 'unknown', controls, 'PATCH_GENERATION')
        contract['trusted_context'] = {'target': 'image:1', 'cve': 'CVE-2020-0001', 'components': ['example'], 'evidence_refs': ['E01']}
        metadata = {'status': 'PATCH_GENERATION', 'target': 'image:1', 'cve': 'CVE-2020-0001', 'strategy': 'UNIVERSAL_STRATEGY', 'components': ['example'], 'candidate': {'identity': 'example', 'version': '2', 'source': 'vendor'}, 'language': 'POSIX_SH', 'context': 'TARGET_CONTAINER', 'reason': 'Candidate requires review.', 'evidence': ['E01'], 'requirements': [], 'human_review_required': True}
        result = validate_response({'metadata': metadata, 'script': 'custom-operation example'}, contract)
        self.assertFalse(result.valid)
        self.assertEqual('MANUAL_REVIEW', result.policy_assessment)

        self.assertEqual(['fix_strategy'], contract['effective_controls']['required'])
        self.assertEqual('SET', contract['effective_controls']['values']['fix_strategy']['status'])

        no_evidence = build_direct_response_contract('UNIVERSAL_STRATEGY', 'unknown', controls, 'PATCH_GENERATION')
        no_evidence['trusted_context'] = {**contract['trusted_context'], 'evidence_refs': []}
        self.assertFalse(validate_response({'metadata': metadata, 'script': 'custom-operation example'}, no_evidence).valid)

    def test_every_ready_profile_strategy_supplies_its_own_validation_config(self):
        root = Path(__file__).resolve().parents[2] / "research_profiles"
        count = 0
        for path in root.glob("*/generation.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("generation_mode") == "DIRECT_PROFILE_GENERATION":
                self.assertEqual("VIPER_V4_DIRECT_RESPONSE", data["validation"]["contract_id"])
                continue
            for strategy_id, strategy in data["strategies"].items():
                generation = strategy.get("generation", {})
                if generation.get("status") != "READY_FOR_COMPOSITION":
                    continue
                validation = generation["validation"]
                controls = {
                    "fix_strategy": strategy_id,
                    "component_origin": validation["candidate_constraints"]["allowed_component_origins"][0],
                    "fix_source": validation["candidate_constraints"]["allowed_sources"][0],
                    "fix_selection_policy": "MINIMUM_FIXED",
                }
                contract = build_direct_response_contract(strategy_id, "unknown", controls, "PATCH_GENERATION", validation_config=validation)
                self.assertEqual(validation, contract["validation_config"], (path, strategy_id))
                self.assertEqual(validation["allowed_interpreters"], contract["response_schema"]["properties"]["language"]["enum"])
                self.assertEqual(validation["allowed_execution_contexts"], contract["response_schema"]["properties"]["context"]["enum"])
                self.assertEqual({"const": strategy_id}, contract["response_schema"]["properties"]["strategy"])
                count += 1
        self.assertGreater(count, 0)

    def test_profile_contract_rejects_unresolved_controls_bad_candidate_missing_evidence_and_unsafe_script(self):
        root = Path(__file__).resolve().parents[2] / "research_profiles/viper/generation.json"
        validation = json.loads(root.read_text(encoding="utf-8"))["strategies"]["PACKAGE_CHANGE"]["generation"]["validation"]
        controls = {'fix_strategy': 'PACKAGE_CHANGE', 'component_origin': 'OS_PACKAGE', 'fix_source': 'PACKAGE_REPOSITORY', 'fix_selection_policy': 'MINIMUM_FIXED'}
        contract = build_direct_response_contract('PACKAGE_CHANGE', 'unknown', controls, 'PATCH_GENERATION', validation_config=validation)
        contract['trusted_context'] = {'target': 'image:1', 'cve': 'CVE-2020-0001', 'components': ['example'], 'evidence_refs': ['E01']}
        metadata = {'status': 'PATCH_GENERATION', 'target': 'image:1', 'cve': 'CVE-2020-0001', 'strategy': 'PACKAGE_CHANGE', 'components': ['example'], 'candidate': {'identity': 'example', 'version': '2', 'source': 'PACKAGE_REPOSITORY'}, 'language': 'POSIX_SH', 'context': 'TARGET_CONTAINER', 'reason': 'Fixed candidate.', 'evidence': ['E01'], 'requirements': [], 'human_review_required': True}
        proposal = {'metadata': metadata, 'script': 'set -e\napt-get install example=2'}
        self.assertEqual('MANUAL_REVIEW', validate_response(proposal, contract).policy_assessment)

        bad_candidate = dict(metadata, candidate={**metadata['candidate'], 'source': 'UNTRUSTED_SOURCE'})
        self.assertFalse(validate_response({'metadata': bad_candidate, 'script': proposal['script']}, contract).valid)
        self.assertFalse(validate_response({'metadata': {**metadata, 'evidence': []}, 'script': proposal['script']}, contract).valid)
        self.assertFalse(validate_response({'metadata': metadata, 'script': 'set -e\nrm -rf /'}, contract).valid)

        unresolved_controls = {'fix_strategy': 'PACKAGE_CHANGE', 'component_origin': 'OS_PACKAGE', 'fix_source': 'UNKNOWN', 'fix_selection_policy': 'MINIMUM_FIXED'}
        unresolved = build_direct_response_contract('PACKAGE_CHANGE', 'unknown', unresolved_controls, 'PATCH_GENERATION', validation_config=validation)
        unresolved['trusted_context'] = contract['trusted_context']
        rejected = validate_response(proposal, unresolved)
        self.assertFalse(rejected.valid)
        self.assertTrue(any('controls are unresolved' in item for item in rejected.errors))
