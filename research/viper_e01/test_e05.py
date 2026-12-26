import json
import tempfile
import unittest
from pathlib import Path

from research.viper_e01.e02_contract import add_review
from research.viper_e01.e04_stats import aggregate, export_json_csv
from research.viper_e01.e05_workflow import create_packet, statistics_input, verify_record
from standalone_patch_assist.response_contracts import build_direct_response_contract


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.gen = self.root/'case'; self.gen.mkdir()
        contract = build_direct_response_contract('PACKAGE_CHANGE', 'unknown', {}, 'PATCH_GENERATION')
        contract['trusted_context'] = {'target':'image:1', 'cve':'CVE-2020-0001', 'components':['example'], 'evidence_refs':['E01']}
        (self.gen/'evidence_bundle.json').write_text('{"evidence_refs":[]}')
        (self.gen/'contract_configuration.json').write_text(json.dumps(contract))
        (self.gen/'patch_prompt_input.json').write_text(json.dumps({'prompt_configuration': {'output_requirements': {'response_schema': contract['response_schema']}}}))
        (self.gen/'final_prompt.txt').write_text('synthetic prompt')

    def tearDown(self): self.tmp.cleanup()

    def test_raw_parse_failure_still_allows_human_content_review(self):
        raw = self.root/'raw.txt'; raw.write_text('unfenced inspectable synthetic content')
        packet = create_packet(self.gen, self.root/'p', raw, origin='SYNTHETIC')
        record = json.loads((packet/'evaluation_record.json').read_text())
        self.assertFalse(record['automatic']['parsed'])
        record['human_assessments'] = add_review(record['human_assessments'], 'evidence_traceability', 'a', 'FAIL', 'No supplied evidence', ['original_raw.txt'], '2026-01-01T00:00:00Z')
        record['human_assessments'] = add_review(record['human_assessments'], 'evidence_traceability', 'b', 'PASS', 'Evidence reviewed', ['original_raw.txt'], '2026-01-01T00:00:00Z')
        verify_record(record, packet)
        stats = aggregate([statistics_input(record, packet)])[0]
        self.assertEqual(stats['differing_checks'], 1)
        self.assertIsNone(record['automatic']['validation'])
        self.assertEqual(json.loads((packet/'e01/record.json').read_text())['origin'], 'SYNTHETIC')
        record['human_assessments'] = add_review(record['human_assessments'], 'response_contract', 'a', 'PASS', 'Invalid synthetic claim', ['original_raw.txt'], '2026-01-01T00:00:00Z')
        with self.assertRaises(ValueError): verify_record(record, packet)
        record['human_assessments']['response_contract'] = []
        record['automatic']['parsed'] = True
        with self.assertRaises(ValueError): verify_record(record, packet)

    def test_normalized_separation_missing_cost_export_and_mixing(self):
        raw = self.root/'raw'; raw.write_text('raw')
        normalized = self.root/'normalized'; normalized.write_text('```json\n{}\n```')
        packet = create_packet(self.gen, self.root/'p', normalized, original_raw=raw, kind='NORMALIZED', origin='SYNTHETIC', normalization_provenance='Synthetic test transformation')
        record = json.loads((packet/'evaluation_record.json').read_text())
        self.assertEqual((packet/'original_raw.txt').read_text(), 'raw')
        item = statistics_input(record, packet)
        result = aggregate([item], ('module_profile',))
        self.assertIsNone(result[0]['efficiency']['input_tokens']['mean'])
        export_json_csv(result, self.root/'a.json', self.root/'a.csv')
        self.assertTrue((self.root/'a.csv').exists())
        for change in ({'origin':'RESEARCH'}, {'assessment_kind':'RAW'}):
            with self.assertRaises(ValueError): aggregate([item, item | change])
        with self.assertRaises(FileExistsError): create_packet(self.gen, packet, raw, origin='SYNTHETIC')


if __name__ == '__main__': unittest.main()
