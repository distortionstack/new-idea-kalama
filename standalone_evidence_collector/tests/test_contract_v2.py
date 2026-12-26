import copy
import json
from pathlib import Path
import unittest

from standalone_evidence_collector.validation.core import _validate_v2, validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_evidence_collector.serialization import with_bundle_digest


class ContractV2Tests(unittest.TestCase):
    def setUp(self):
        self.bundle = json.loads((Path(__file__).parents[1] / 'fixtures/valid/complete_partial_bundle.json').read_text())
        self.assertTrue(validate_bundle(self.bundle).valid)
        self.bundle['contract_version'] = self.bundle['request']['contract_version'] = '2.0.0'
        self.bundle['fact_registry']['predicate_registry']['version'] = '2.0.0'
        subject = copy.deepcopy(self.bundle['identities']['subjects'][1])
        subject['subject_id'] = '00000000-0000-4000-8000-000000000099'
        subject['subject_kind'] = 'finding'
        self.bundle['identities']['subjects'].append(subject)
        ref = self.bundle['evidence_references'][0]
        self.relation = {
            'relation_id': '00000000-0000-4000-8000-000000000098',
            'relation_key': deterministic_hash_key({}, key_type='relation'),
            'predicate': 'finding.affects',
            'subject': {'identity_kind': 'finding', 'identity_id': subject['subject_id']},
            'object': {'identity_kind': 'component', 'identity_id': self.bundle['identities']['subjects'][1]['subject_id']},
            'evidence_reference_ids': [ref['evidence_reference_id']],
            'origin_attempt_id': self.bundle['attempts'][0]['attempt_id'],
            'provenance': {k: ref[k] for k in ('source_identity_id', 'acquisition_event_id')},
            'verification': {'status': 'VERIFIED', 'method': 'review'},
        }
        self.relation['relation_key'] = deterministic_hash_key({k: self.relation[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        self.bundle['fact_registry']['relations'] = [self.relation]

    def test_provenance_and_endpoint_validation(self):
        self.assertTrue(_validate_v2(self.bundle).valid, _validate_v2(self.bundle).issues)
        self.assertTrue(validate_bundle(with_bundle_digest(self.bundle)).valid)
        from standalone_patch_assist.pipeline import validate_evidence_bundle
        self.assertTrue(validate_evidence_bundle(with_bundle_digest(self.bundle))['valid'])
        self.relation['object']['identity_kind'] = 'image'
        self.assertIn('INVALID_RELATION_ENDPOINT', _validate_v2(self.bundle).codes())
        self.assertIn('RELATION_KEY_MISMATCH', _validate_v2(self.bundle).codes())
        self.relation['object']['identity_kind'] = 'component'
        self.relation['provenance']['source_identity_id'] = '00000000-0000-4000-8000-000000000097'
        self.assertIn('INVALID_RELATION_PROVENANCE', _validate_v2(self.bundle).codes())

    def test_missing_verification_and_unbound_attempt_are_rejected(self):
        self.relation.pop('verification')
        self.assertIn('SCHEMA_V2', _validate_v2(self.bundle).codes())
        self.relation['verification'] = {'status': 'VERIFIED', 'method': 'review'}
        self.relation['origin_attempt_id'] = '00000000-0000-4000-8000-000000000096'
        self.assertIn('INVALID_RELATION_ATTEMPT', _validate_v2(self.bundle).codes())

    def test_unknown_and_mismatched_versions_are_rejected(self):
        self.bundle['contract_version'] = '9.0.0'
        self.assertIn('UNSUPPORTED_CONTRACT_VERSION', validate_bundle(with_bundle_digest(self.bundle)).codes())
        self.bundle['contract_version'] = '2.0.0'
        self.bundle['request']['contract_version'] = '1.0.0'
        self.assertIn('UNSUPPORTED_CONTRACT_VERSION', validate_bundle(with_bundle_digest(self.bundle)).codes())


def v2_fixture():
    """Synthetic fixture only; never use this as experiment evidence."""
    case = ContractV2Tests()
    case.setUp()
    return case.bundle


def v2_candidate_fixture():
    bundle = v2_fixture()
    component_name = next(o for o in bundle['observations'] if o['predicate'] == 'component.name')
    component_name.pop('subject_proposal', None)
    component_name['subject_ref'] = bundle['identities']['subjects'][1]['subject_id']
    component_name['observation_key'] = deterministic_hash_key({'predicate': 'component.name', 'subject': component_name['subject_ref']}, key_type='observation')
    candidate_id = '00000000-0000-4000-8000-000000000095'
    resource_id = '00000000-0000-4000-8000-000000000094'
    bundle['acquisitions'][0]['status'] = 'succeeded'
    bundle['request']['task_definitions'][0]['provider_id'] = 'candidate-availability'
    bundle['identities']['candidates'].append({'candidate_id': candidate_id, 'candidate_key': deterministic_hash_key({'name': 'openssl', 'version': '3.2'}, key_type='candidate'), 'candidate_type': 'package', 'display_name': 'openssl', 'name': 'openssl', 'version': '3.2'})
    bundle['identities']['resources'].append({'resource_id': resource_id, 'resource_key': deterministic_hash_key({'candidate': candidate_id}, key_type='resource'), 'resource_type': 'repository', 'candidate_id': candidate_id, 'locator': {'kind': 'uri', 'value': 'https://example.invalid/repo'}})
    for index, (predicate, value) in enumerate((('package.available_version', '3.2'), ('repository.version_available', True), ('repository.package_available', True))):
        observation = copy.deepcopy(bundle['observations'][0])
        observation['observation_id'] = f'00000000-0000-4000-8000-{90 + index:012d}'
        observation['observation_key'] = deterministic_hash_key({'candidate': candidate_id, 'resource': resource_id, 'predicate': predicate}, key_type='observation')
        observation['predicate'] = predicate
        observation['subject_ref'] = candidate_id
        observation['value'] = {'value_type': 'version' if predicate == 'package.available_version' else 'boolean', 'value': value}
        bundle['observations'].append(observation)
    correction = copy.deepcopy(bundle['fact_registry']['relations'][0])
    correction['relation_id'] = '00000000-0000-4000-8000-000000000089'
    correction['relation_key'] = deterministic_hash_key({'candidate': candidate_id, 'finding': correction['subject']['identity_id']}, key_type='relation')
    correction['predicate'] = 'candidate.corrects'
    correction['object'] = correction['subject']
    correction['subject'] = {'identity_kind': 'candidate', 'identity_id': candidate_id}
    correction['relation_key'] = deterministic_hash_key({k: correction[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
    bundle['fact_registry']['relations'].append(correction)
    finding = copy.deepcopy(bundle['observations'][0])
    finding['observation_id'] = '00000000-0000-4000-8000-000000000088'
    finding['observation_key'] = deterministic_hash_key({'finding': correction['object']['identity_id'], 'predicate': 'vulnerability.id'}, key_type='observation')
    finding['predicate'] = 'vulnerability.id'
    finding['subject_ref'] = correction['object']['identity_id']
    finding['value'] = {'value_type': 'string', 'value': 'CVE-TEST-0001'}
    bundle['observations'].append(finding)
    return bundle
