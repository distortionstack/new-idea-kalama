import unittest
import tempfile
import json
from pathlib import Path
from research.viper_e01.e04_stats import aggregate, historical_packet, export_json_csv


def run(profile='P00', origin='SYNTHETIC', kind='RAW', run_id=None):
    return {'origin': origin, 'assessment_kind': kind, 'run_id': run_id or profile, 'dimensions': {'experiment': 'synthetic', 'module_profile': profile}, 'received': True, 'parsed': True, 'valid': True, 'reviews': {'syntax_correctness': {'a': 'PASS', 'b': 'FAIL'}, 'target_correctness': {}}, 'efficiency': {'prompt_bytes': 100, 'response_bytes': 50, 'input_tokens': None, 'processing_seconds': 2}}


class E04Tests(unittest.TestCase):
    def test_published_synthetic_cross_run_examples_match_computation(self):
        root = Path('research/viper_e01/sa_e04_synthetic_v2')
        inputs = json.loads((root/'synthetic-runs.json').read_text())
        results = aggregate(inputs, ('module_profile',))
        self.assertEqual(results, json.loads((root/'cross-run-by-profile.json').read_text()))
        self.assertEqual([r['total_runs'] for r in results], [3, 1])
        self.assertEqual(results[0]['efficiency']['processing_seconds']['median'], 3)
        self.assertEqual(results[0]['efficiency']['processing_seconds']['mean'], 4)
        self.assertEqual(results[0]['efficiency']['input_tokens']['samples'], 2)
        self.assertEqual(results[0]['checklist_by_reviewer']['a']['syntax_correctness']['counts']['NOT_APPLICABLE'], 1)
        with self.assertRaisesRegex(ValueError, 'duplicate run'): aggregate(inputs + [inputs[0]])
    def test_groups_disagreements_and_missing(self):
        results = aggregate([run(), run('P01')], ('module_profile',))
        self.assertEqual(len(results), 2)
        item = results[0]
        self.assertEqual(item['reviewer_agreement_rate']['value'], 0)
        self.assertEqual(item['evaluation_coverage']['value'], .5)
        self.assertEqual(item['command_quality']['a']['syntax_correctness']['pass_rate']['value'], 1)
        self.assertIsNone(item['efficiency']['input_tokens']['mean'])
        self.assertEqual(item['efficiency']['processing_seconds']['median'], 2)

    def test_mixing_rejected_and_empty_denominator(self):
        for other in (run(origin='RESEARCH'), run(kind='NORMALIZED')):
            with self.assertRaises(ValueError): aggregate([run(), other])
        with self.assertRaises(ValueError): aggregate([run() | {'checklist_version': 'old'}, run() | {'checklist_version': 'new'}])
        self.assertIsNone(aggregate([])[0]['response_rate']['value'])

    def test_historical(self):
        p='research/viper_ra_runs/revised-manual-inference-20261218/received-evaluation/gemini-hydrogen'
        old=historical_packet(p)
        self.assertTrue(old['valid'])
        self.assertEqual(old['origin'], 'RESEARCH')

    def test_empty_reviews_and_response_consistency(self):
        item = run(); item['reviews'] = {}
        result = aggregate([item])[0]
        self.assertEqual(result['unreviewed_checks'], 12)
        self.assertEqual(result['evaluation_coverage']['denominator'], 12)
        item['parsed'] = None
        with self.assertRaises(ValueError): aggregate([item])

    def test_partial_e02_reviews_still_report_all_twelve_checks(self):
        item = run() | {'checklist_version': 'e02-checklist/v2'}
        result = aggregate([item])[0]
        self.assertEqual(len(result['checklist_by_reviewer']['a']), 12)
        self.assertEqual(result['evaluation_coverage']['denominator'], 12)
        self.assertIsNone(result['checklist_by_reviewer']['a']['response_contract']['pass_rate']['value'])

    def test_count_and_no_overwrite(self):
        item = run(); item['efficiency']['input_tokens'] = 1.5
        with self.assertRaises(ValueError): aggregate([item])
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d)/'a.json', Path(d)/'b.csv'
            export_json_csv(aggregate([run()]), a, b)
            old = a.read_bytes()
            with self.assertRaises(FileExistsError): export_json_csv([], a, b)
            self.assertEqual(a.read_bytes(), old)

    def test_multiple_runs_profiles_complete_states_and_deduplication(self):
        from research.viper_e01.e02_contract import load_checklist
        checks = [item['id'] for item in load_checklist()['checks']]
        runs = []
        for i in range(4):
            item = run('P00' if i < 3 else 'P01', run_id=f'run-{i}')
            item['reviews'] = {check: {} for check in checks}
            item['reviews']['response_contract'] = {'a': ('PASS', 'FAIL', 'PASS', 'PENDING_REVIEW')[i], 'b': ('PASS', 'FAIL', 'PASS', 'PENDING_REVIEW')[i]}
            item['reviews']['syntax_correctness'] = {'a': ('PASS', 'NOT_RUN', 'NOT_APPLICABLE', 'ERROR')[i], 'b': ('PASS', 'ERROR', 'NOT_APPLICABLE', 'PENDING_REVIEW')[i]}
            item['reviews']['evidence_traceability'] = {'a': ('PASS', 'FAIL', 'PASS', 'PENDING_REVIEW')[i], 'b': ('PASS', 'PASS', 'PASS', 'PENDING_REVIEW')[i]}
            if i == 1:
                item['parsed'] = False; item['valid'] = None
            item['efficiency'] = {'prompt_bytes': 100+i*10, 'response_bytes': 50+i*10,
                                  'input_tokens': [10, None, 30, 40][i], 'output_tokens': [2, 4, None, 8][i],
                                  'processing_seconds': [1, 3, 8, None][i], 'retry_count': [0, 1, None, 2][i]}
            runs.append(item)
        first, second = aggregate(runs, ('module_profile',))
        self.assertEqual((first['total_runs'], second['total_runs']), (3, 1))
        self.assertEqual(first['parsing_success_rate'], {'numerator': 2, 'denominator': 3, 'samples': 3, 'value': 2/3})
        self.assertEqual(first['efficiency']['processing_seconds']['mean'], 4)
        self.assertEqual(first['efficiency']['processing_seconds']['median'], 3)
        self.assertEqual(first['efficiency']['input_tokens']['samples'], 2)
        self.assertEqual(first['efficiency']['input_tokens']['mean'], 20)
        self.assertEqual(len(first['checklist_by_reviewer']['a']), 12)
        response = first['checklist_by_reviewer']['a']['response_contract']
        self.assertEqual([response['counts'][s] for s in ('PASS', 'FAIL', 'NOT_APPLICABLE')], [2, 1, 0])
        self.assertEqual(response['pass_rate']['value'], 2/3)
        self.assertEqual(response['fail_rate']['value'], 1/3)
        self.assertEqual(first['checklist_by_reviewer']['a']['syntax_correctness']['counts']['NOT_APPLICABLE'], 1)
        self.assertGreater(first['differing_checks'], 0)
        self.assertEqual(second['checklist_by_reviewer']['a']['response_contract']['counts']['PENDING_REVIEW'], 1)
        self.assertEqual(second['checklist_by_reviewer']['a']['syntax_correctness']['counts']['ERROR'], 1)
        with self.assertRaisesRegex(ValueError, 'duplicate run'): aggregate([runs[0], runs[0]])
        with self.assertRaisesRegex(ValueError, 'duplicate run'): aggregate([runs[0], runs[0] | {'dimensions': {'experiment':'synthetic','module_profile':'P99'}}])
