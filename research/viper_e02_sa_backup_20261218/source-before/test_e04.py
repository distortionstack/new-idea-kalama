import unittest
import tempfile
from pathlib import Path
from research.viper_e01.e04_stats import aggregate, historical_packet, export_json_csv


def run(profile='P00', origin='SYNTHETIC', kind='RAW'):
    return {'origin': origin, 'assessment_kind': kind, 'dimensions': {'module_profile': profile}, 'received': True, 'parsed': True, 'valid': True, 'reviews': {'syntax_correctness': {'a': 'PASS', 'b': 'FAIL'}, 'target_correctness': {}}, 'efficiency': {'prompt_bytes': 100, 'response_bytes': 50, 'input_tokens': None, 'processing_seconds': 2}}


class E04Tests(unittest.TestCase):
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

    def test_count_and_no_overwrite(self):
        item = run(); item['efficiency']['input_tokens'] = 1.5
        with self.assertRaises(ValueError): aggregate([item])
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d)/'a.json', Path(d)/'b.csv'
            export_json_csv(aggregate([run()]), a, b)
            old = a.read_bytes()
            with self.assertRaises(FileExistsError): export_json_csv([], a, b)
            self.assertEqual(a.read_bytes(), old)
