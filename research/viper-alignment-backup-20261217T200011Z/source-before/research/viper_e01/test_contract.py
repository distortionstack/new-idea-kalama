import copy
import json
from pathlib import Path
import unittest

from research.viper_e01.contract import GROUPS, checklist_digest, validate_checklist, validate_record

HERE = Path(__file__).parent


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((HERE / 'checklist.json').read_text())
        self.record = json.loads((HERE / 'synthetic_record.json').read_text())

    def test_disagreement_and_all_checks(self):
        validate_record(self.record, self.config)
        self.assertEqual({c['group'] for c in self.config['checks']}, GROUPS)
        item = self.record['quality'][0]
        self.assertEqual([r['decision'] for r in item['reviews']], ['PASS', 'FAIL'])
        self.assertEqual(item['review_status'], 'PENDING_REVIEW')
        self.assertIsNone(item['rationale'])
        self.assertTrue(item['missing_evidence'] and item['limitations'] and item['evidence_refs'])
        self.assertEqual(len(self.record['quality']), len(self.config['checks']))

    def test_identity_and_binding(self):
        for key in ('experiment_id', 'run_id', 'definition_id', 'definition_version', 'profile_id', 'model_id', 'model_config_ref', 'checklist_version', 'checklist_sha256'):
            r = copy.deepcopy(self.record); r[key] = ''
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_record(r, self.config)
        changed = copy.deepcopy(self.config)
        changed['checks'][0]['description'] += ' changed'
        with self.assertRaises(ValueError):
            validate_record(self.record, changed)
        self.assertNotEqual(checklist_digest(self.config), checklist_digest(changed))
        r = copy.deepcopy(self.record); r['case']['id'] = ''
        with self.assertRaises(ValueError):
            validate_record(r, self.config)

    def test_missing_check_rejected(self):
        self.record['quality'].pop()
        with self.assertRaises(ValueError):
            validate_record(self.record, self.config)

    def test_observation_and_review_consistency(self):
        for state, source, result, status in [
            ('OBSERVED', 'NONE', 'x', 'PENDING_REVIEW'),
            ('OBSERVED', 'MODEL_ASSERTION', None, 'PENDING_REVIEW'),
            ('NOT_RUN', 'NONE', 'x', 'NOT_RUN'),
            ('NOT_RUN', 'MODEL_ASSERTION', None, 'NOT_RUN'),
            ('ERROR', 'NONE', 'x', 'ERROR'),
            ('OBSERVED', 'MODEL_ASSERTION', 'x', 'NOT_RUN'),
            ('OBSERVED', 'MODEL_ASSERTION', 'x', 'ERROR'),
            ('OBSERVED', 'MODEL_ASSERTION', 'x', 'PASS'),
        ]:
            r = copy.deepcopy(self.record); item = r['quality'][1]
            item['observation'] = dict(state=state, source=source, result=result)
            item['review_status'] = status
            with self.subTest(state=state, source=source, result=result, status=status), self.assertRaises(ValueError):
                validate_record(r, self.config)
        r = copy.deepcopy(self.record)
        r['quality'][1]['review_status'] = 'PENDING_REVIEW'
        validate_record(r, self.config)
        r['quality'][1]['observation'] = dict(state='ERROR', source='AUTOMATIC_OBSERVATION', result=None)
        r['quality'][1]['review_status'] = 'ERROR'
        validate_record(r, self.config)
        r = copy.deepcopy(self.record); r['quality'][0]['reviews'][1]['reviewer_id'] = r['quality'][0]['reviews'][0]['reviewer_id']
        with self.assertRaises(ValueError):
            validate_record(r, self.config)

    def test_cost_available_zero_and_unavailable(self):
        self.record['cost'][0]['value'] = 0
        validate_record(self.record, self.config)
        for field, value in [('value', 0), ('state', 'AVAILABLE'), ('unit', ''), ('provenance', ''), ('id', '')]:
            r = copy.deepcopy(self.record); r['cost'][1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_record(r, self.config)
        r = copy.deepcopy(self.record); r['cost'][1]['id'] = r['cost'][0]['id']
        with self.assertRaises(ValueError):
            validate_record(r, self.config)

    def test_justification_fields_and_origin_required(self):
        for key in ('rationale', 'evidence_refs', 'missing_evidence', 'limitations'):
            r = copy.deepcopy(self.record); del r['quality'][0][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_record(r, self.config)
        r = copy.deepcopy(self.record)
        r['quality'][0]['rationale'] = 'Synthetic technical justification'
        self.assertEqual(validate_record(r, self.config)['quality'][0]['rationale'], 'Synthetic technical justification')
        r = copy.deepcopy(self.record); del r['quality'][0]['reviews'][0]['reason']
        with self.assertRaises(ValueError):
            validate_record(r, self.config)
        self.assertEqual(self.record['origin'], 'SYNTHETIC')
        for origin in ('', 'UNKNOWN'):
            r = copy.deepcopy(self.record); r['origin'] = origin
            with self.assertRaises(ValueError):
                validate_record(r, self.config)
        r = copy.deepcopy(self.record); r['origin'] = 'RESEARCH'
        validate_record(r, self.config)

    def test_invalid_checklist(self):
        self.config['checks'].append(self.config['checks'][0])
        with self.assertRaises(ValueError):
            validate_checklist(self.config)

    def test_only_version_two(self):
        for version in ('1', '3', '2.0', 'unknown'):
            r = copy.deepcopy(self.record); r['version'] = version
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, 'unsupported record version'):
                validate_record(r, self.config)

    def test_reviewer_decisions_for_each_observation_state(self):
        for state, source, result in [('OBSERVED', 'MODEL_ASSERTION', 'assertion'),
                                      ('NOT_RUN', 'NONE', None),
                                      ('ERROR', 'AUTOMATIC_OBSERVATION', None)]:
            for decision in ('PASS', 'FAIL', 'PENDING_REVIEW', 'NOT_APPLICABLE', 'NOT_RUN', 'ERROR'):
                r = copy.deepcopy(self.record); item = r['quality'][1]
                item['observation'] = dict(state=state, source=source, result=result)
                item['review_status'] = 'PENDING_REVIEW'
                review = copy.deepcopy(r['quality'][0]['reviews'][0]); review['decision'] = decision
                item['reviews'] = [review]
                with self.subTest(state=state, decision=decision):
                    if state != 'OBSERVED' and decision in ('PASS', 'FAIL'):
                        with self.assertRaises(ValueError):
                            validate_record(r, self.config)
                    else:
                        validate_record(r, self.config)

    def test_permitted_units_and_integer_counts(self):
        for kind, unit, value in [('information_requirements', 'bytes', 0),
                                  ('information_requirements', 'records', 1),
                                  ('token_consumption', 'tokens', 2),
                                  ('processing_time', 'seconds', 0.5),
                                  ('monetary_cost', 'THB', 1.5),
                                  ('human_effort', 'person-seconds', 1.5),
                                  ('retry_count', 'count', 2)]:
            r = copy.deepcopy(self.record)
            r['cost'][0].update(kind=kind, unit=unit, value=value)
            with self.subTest(kind=kind, unit=unit):
                validate_record(r, self.config)
        for kind, unit, value in [('token_consumption', 'seconds', 2),
                                  ('monetary_cost', 'ZZZ', 2),
                                  ('processing_time', 'milliseconds', 2),
                                  ('information_requirements', 'bytes', 0.5),
                                  ('token_consumption', 'tokens', 1.0),
                                  ('retry_count', 'count', 0.5)]:
            for state in ('AVAILABLE', 'UNAVAILABLE'):
                if state == 'UNAVAILABLE' and isinstance(value, float):
                    continue
                r = copy.deepcopy(self.record)
                r['cost'][0].update(kind=kind, unit=unit, value=value if state == 'AVAILABLE' else None, state=state)
                with self.subTest(kind=kind, unit=unit, value=value, state=state), self.assertRaises(ValueError):
                    validate_record(r, self.config)


if __name__ == '__main__':
    unittest.main()
