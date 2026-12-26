"""Synthetic proposal fixtures; no commands are executed."""
import json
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
        contract = build_direct_response_contract(strategy, 'unknown', {}, 'PATCH_GENERATION')
        contract['trusted_context'] = {'target': 'image:1', 'cve': 'CVE-2020-0001', 'components': ['example'], 'evidence_refs': ['E01']}
        context = {'PACKAGE_CHANGE': 'TARGET_CONTAINER', 'DEPENDENCY_CHANGE': 'MAVEN_PROJECT', 'ARTIFACT_REPLACEMENT': 'TARGET_CONTAINER', 'BASE_IMAGE_CHANGE': 'BUILD_CONTEXT'}[strategy]
        metadata = {'status': 'CONDITIONAL_PATCH_GENERATION', 'target': 'image:1', 'cve': 'CVE-2020-0001', 'strategy': strategy, 'components': ['example'], 'candidate': {'identity': 'example', 'version': '2', 'source': 'test'}, 'language': 'POSIX_SH', 'context': context, 'reason': 'Fixed candidate.', 'evidence': ['E01'], 'requirements': ['Repository access required']}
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
