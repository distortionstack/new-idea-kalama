"""Offline checks for the active limited Self-Patch profile."""
import copy
import json
from pathlib import Path
import unittest

from research_profiles.self_patch.decision import decide
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle
from standalone_patch_assist.pipeline import validate_evidence_bundle
from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture


def _package_bundle():
    bundle = v2_candidate_fixture()
    component = bundle['identities']['subjects'][1]['subject_id']
    name = next(r for r in bundle['observations'] if r['predicate'] == 'component.name')
    name.pop('subject_proposal', None)
    name['subject_ref'] = component
    relation = copy.deepcopy(bundle['fact_registry']['relations'][0])
    relation['relation_id'] = '00000000-0000-4000-8000-000000000080'
    relation['predicate'] = 'candidate.compatible'
    relation['subject'] = {'identity_kind': 'candidate', 'identity_id': '00000000-0000-4000-8000-000000000095'}
    relation['relation_key'] = deterministic_hash_key({k: relation[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
    bundle['fact_registry']['relations'].append(relation)
    definition = copy.deepcopy(bundle['request']['task_definitions'][0])
    definition['task_definition_id'] = '00000000-0000-4000-8000-000000000079'
    definition['provider_id'] = 'package-context'
    bundle['request']['task_definitions'].append(definition)
    task = copy.deepcopy(bundle['tasks'][0])
    task.update(task_id='00000000-0000-4000-8000-000000000078', task_definition_id=definition['task_definition_id'], attempt_ids=['00000000-0000-4000-8000-000000000077'])
    task['deduplication_key'] = deterministic_hash_key({'task': 'package-context'}, key_type='task')
    bundle['tasks'].append(task)
    attempt = copy.deepcopy(bundle['attempts'][0])
    attempt.update(attempt_id=task['attempt_ids'][0], task_id=task['task_id'], provider_result_id='00000000-0000-4000-8000-000000000076')
    bundle['attempts'].append(attempt)
    provider = copy.deepcopy(bundle['provider_results'][0])
    provider.update(provider_result_id=attempt['provider_result_id'], attempt_id=attempt['attempt_id'], task_id=task['task_id'])
    provider['output']['observations'] = []
    bundle['provider_results'].append(provider)
    for index, (predicate, value) in enumerate((('package.installed_version', '3.1.4'), ('package.manager', 'apk'))):
        record = copy.deepcopy(bundle['observations'][0])
        record.update(observation_id=f'00000000-0000-4000-8000-{74 + index:012d}', predicate=predicate, origin_attempt_id=attempt['attempt_id'])
        record['observation_key'] = deterministic_hash_key({'predicate': predicate, 'subject': component}, key_type='observation')
        record['value'] = {'value_type': 'string', 'value': value}
        bundle['observations'].append(record)
    return with_bundle_digest(bundle)


class SelfPatchTests(unittest.TestCase):
    def test_verified_corrected_available_compatible_candidate(self):
        bundle = _package_bundle()
        validate_evidence_bundle(bundle)
        result = compose_profiled_bundle(bundle, profile='self_patch', authority=lambda *_: True)
        self.assertEqual('SELECTED', result.decision.status)
        self.assertEqual('TARGETED_OS_PACKAGE', result.decision.research_strategy_id)
        self.assertIsNone(result.decision.execution_mechanism_id)
        missing = copy.deepcopy(bundle)
        next(r for r in missing['observations'] if r['predicate'] == 'repository.version_available')['value']['value'] = False
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(with_bundle_digest(missing), {}).status)
        wrong_context = copy.deepcopy(bundle)
        wrong_context['fact_registry']['relations'] = [r for r in wrong_context['fact_registry']['relations'] if r['predicate'] != 'candidate.compatible']
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(with_bundle_digest(wrong_context), {}).status)

    def test_fixed_version_without_candidate_availability_is_not_selected(self):
        from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle

        bundle = synthetic_bundle(('package.installed_version', '3.1.4'), ('package.manager', 'apk'), ('vulnerability.fixed_version', '3.2.0'))
        self.assertNotEqual('SELECTED', decide(bundle, {}).status)

    def test_whole_upgrade_applicability_requires_scoped_transaction_impact(self):
        bundle = _package_bundle()
        component = bundle['identities']['subjects'][1]['subject_id']
        record = copy.deepcopy(next(item for item in bundle['observations'] if item['predicate'] == 'component.name'))
        record.update(observation_id='00000000-0000-4000-8000-000000000111', predicate='policy.constraint',
                      subject_ref=component, value={'value_type': 'string', 'value': 'whole-upgrade permitted'})
        record['observation_key'] = deterministic_hash_key({'predicate': 'policy.constraint', 'subject': component}, key_type='observation')
        bundle['observations'].append(record)
        bundle = with_bundle_digest(bundle)
        result = decide(bundle, {'research_strategy': 'WHOLE_UPGRADE'}, authority=lambda *_: True)
        self.assertEqual('UNSUPPORTED_MECHANISM', result.status)
        self.assertEqual('WHOLE_UPGRADE', result.research_strategy_id)

        missing_impact = copy.deepcopy(bundle)
        missing_impact['observations'] = [item for item in missing_impact['observations'] if item['predicate'] != 'policy.constraint']
        result = decide(with_bundle_digest(missing_impact), {'research_strategy': 'WHOLE_UPGRADE'}, authority=lambda *_: True)
        self.assertEqual('INSUFFICIENT_EVIDENCE', result.status)

    def test_distinct_candidate_proposals_do_not_conflict(self):
        from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle

        bundle = synthetic_bundle(('package.installed_version', '3.1.4'), ('package.manager', 'apk'), ('vulnerability.fixed_version', '3.2.0'))
        for index, version in enumerate(('4.0', '5.0')):
            record = copy.deepcopy(bundle['observations'][0])
            record['observation_id'] = f'candidate-{index}'
            record.pop('subject_ref')
            record['subject_proposal'] = {'subject_kind': 'candidate', 'discovery_ref': f'candidate-{index}'}
            record['predicate'] = 'component.version'
            record['value']['value'] = version
            bundle['observations'].append(record)
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(bundle, {}).status)

    def test_unrelated_package_evidence_does_not_establish_ownership(self):
        from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle

        bundle = synthetic_bundle(('package.installed_version', '3.1.4'), ('package.manager', 'apk'), ('vulnerability.fixed_version', '3.2.0'))
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(bundle, {}).status)
        for record in bundle['observations']:
            if record['predicate'] in {'package.installed_version', 'package.manager', 'vulnerability.fixed_version'}:
                record['subject_ref'] = bundle['request']['target']['identity_id']
        self.assertNotEqual('SELECTED', decide(bundle, {}).status)

    def test_valid_fixture_decides_from_evidence_and_is_unchanged(self):
        path = Path(__file__).resolve().parents[2] / 'research/research_profiles_rd01/sa_revision_20261220/rd04_current_synthetic_fa03/evidence_bundle.json'
        bundle = json.loads(path.read_text())
        validate_evidence_bundle(bundle)
        before = copy.deepcopy(bundle)
        decision = decide(bundle, {})
        self.assertIn(decision.status, ('SELECTED', 'UNSUPPORTED_MECHANISM', 'INSUFFICIENT_EVIDENCE'))
        self.assertTrue(decision.applied_rule_ids)
        self.assertTrue(decision.reason)
        self.assertEqual(bundle, before)
        result = compose_profiled_bundle(bundle, profile='self_patch')
        self.assertEqual(result.decision.profile_id, 'self_patch')
        self.assertEqual(result.decision.status, decision.status)
        self.assertTrue(result.decision.reason)

    def test_invalid_input_rejected(self):
        with self.assertRaises(TypeError):
            decide(None, {})
