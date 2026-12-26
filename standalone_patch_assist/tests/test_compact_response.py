"""Synthetic response fixtures; these are not actual model outputs."""
import json
import unittest

from standalone_patch_assist.response_contracts import (
    STRATEGY_PROFILES, build_compact_response_contract, build_response_contract, parse_compact_response, validate_response,
)


class CompactResponseTests(unittest.TestCase):
    def contract(self, strategy):
        profile = STRATEGY_PROFILES[strategy]
        controls = {'fix_strategy': strategy, 'component_origin': profile['allowed_component_origins'][0],
                    'fix_source': profile['allowed_sources'][0], 'fix_selection_policy': 'MINIMUM_FIXED'}
        contract = build_compact_response_contract(strategy, 'unknown', controls, 'PATCH_GENERATION')
        contract['trusted_context'] = {'target': 'image:1', 'cve': 'CVE-2020-0001', 'components': ['example']}
        return contract

    def metadata(self, strategy):
        context = {'PACKAGE_CHANGE': 'TARGET_CONTAINER', 'DEPENDENCY_CHANGE': 'MAVEN_PROJECT',
                   'ARTIFACT_REPLACEMENT': 'TARGET_CONTAINER', 'BASE_IMAGE_CHANGE': 'BUILD_CONTEXT'}[strategy]
        return {'status': 'CONDITIONAL_PATCH_GENERATION', 'target': 'image:1', 'cve': 'CVE-2020-0001',
                'strategy': strategy, 'components': ['example'], 'candidate': {'identity': 'example',
                'version': '2', 'source': STRATEGY_PROFILES[strategy]['allowed_sources'][0], 'verification_status': 'PARTIAL'},
                'language': 'POSIX_SH', 'context': context, 'reason': 'check locally',
                'evidence': ['E1'], 'limitations': ['availability unknown'], 'recovery': 'restore backup'}

    def test_roundtrip_raw_script(self):
        script = "#!/bin/sh\nname='example'\nif [ -n \"$name\" ]; then\n  : \"$name\"\nfi\nfor x in \"$name\"; do\n  printf '%s\\n' \"$x\" | cat\ndone\napt-get install \\\n  example\ndpkg-query -W example"
        text = '```json\n' + json.dumps(self.metadata('PACKAGE_CHANGE')) + '\n```\n```sh\n' + script + '\n```'
        parsed = parse_compact_response(text)
        self.assertEqual(script, parsed['script'])
        self.assertTrue(validate_response(parsed, self.contract('PACKAGE_CHANGE'), available_evidence_refs=['E1']).valid)

    def test_strategies_and_manual_review(self):
        scripts = {
            'PACKAGE_CHANGE': 'apt-get install example\ndpkg-query -W example',
            'DEPENDENCY_CHANGE': 'sed -i s/a/b/ pom.xml\nmvn dependency:resolve\nmvn dependency:tree',
            'ARTIFACT_REPLACEMENT': 'sha256sum -c sums\ncp replacement example\nsha256sum example',
            'BASE_IMAGE_CHANGE': "sed -i 's/FROM old/FROM new/' Dockerfile\ndocker build .\ndocker inspect image",
        }
        for strategy, script in scripts.items():
            with self.subTest(strategy=strategy):
                result = validate_response({'metadata': self.metadata(strategy), 'script': script}, self.contract(strategy))
                self.assertTrue(result.valid, result.errors)
                missing = validate_response({'metadata': self.metadata(strategy), 'script': 'echo unknown'}, self.contract(strategy))
                self.assertEqual('MANUAL_REVIEW', missing.policy_assessment)

    def test_identity_controls_states_and_evidence(self):
        contract = self.contract('PACKAGE_CHANGE')
        for key, value in [('target', 'other'), ('cve', 'CVE-2020-9999'), ('components', ['unrelated']), ('strategy', 'BASE_IMAGE_CHANGE')]:
            metadata = self.metadata('PACKAGE_CHANGE')
            metadata[key] = value
            self.assertFalse(validate_response({'metadata': metadata, 'script': 'apt-get install example\ndpkg-query -W example'}, contract).valid)
        metadata = self.metadata('PACKAGE_CHANGE')
        metadata['status'] = 'PATCH_GENERATION'
        self.assertTrue(validate_response({'metadata': metadata, 'script': 'apt-get install example\ndpkg-query -W example'}, contract).valid)
        self.assertFalse(validate_response({'metadata': metadata, 'script': 'if then'}, contract).valid)
        for state in ('INFORMATION_REQUIRED', 'NO_APPLICABLE_FIX'):
            metadata = self.metadata('PACKAGE_CHANGE')
            metadata['status'] = state
            del metadata['candidate']
            result = validate_response({'metadata': metadata, 'script': None}, contract, available_evidence_refs=['E1'])
            self.assertTrue(result.valid, result.errors)
        controlled = build_compact_response_contract('PACKAGE_CHANGE', 'unknown', {'fix_strategy': 'PACKAGE_CHANGE', 'component_origin': 'OS_PACKAGE', 'fix_source': 'UNKNOWN', 'fix_selection_policy': 'MINIMUM_FIXED'}, 'PATCH_GENERATION')
        self.assertFalse(validate_response({'metadata': self.metadata('PACKAGE_CHANGE'), 'script': 'apt-get install example\ndpkg-query -W example'}, controlled).valid)
        metadata = self.metadata('PACKAGE_CHANGE')
        self.assertFalse(validate_response({'metadata': metadata, 'script': 'apt-get install example\ndpkg-query -W example'}, contract, available_evidence_refs=[]).valid)
        self.assertEqual('standalone.patch-response/v2', build_response_contract('PACKAGE_CHANGE', 'unknown', {}, 'PATCH_GENERATION')['version'])


if __name__ == '__main__':
    unittest.main()
