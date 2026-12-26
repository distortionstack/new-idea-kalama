import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from standalone_patch_assist import research_taxonomy as tax
from standalone_patch_assist import classification_projection as proj
from standalone_patch_assist.classification_prompt import ClassificationError, generate_prompt, validate_response, main
from standalone_patch_assist.tests.contracts.test_classification_projection import BUNDLE, INPUT

HERE = Path(__file__).parent


class ClassificationPromptTests(unittest.TestCase):
    def setUp(self):
        self.taxonomy = tax.load_taxonomy(HERE / 'fixtures/synthetic-taxonomy.json')
        data = json.loads(INPUT.read_text())
        self.projection = proj.build_projection(json.loads(BUNDLE.read_text()), data['case_id'], data['dataset_version'], data['methods'], data['policy'])
        self.expected = dict(expected_taxonomy_id=self.taxonomy['taxonomy_id'], expected_taxonomy_version=self.taxonomy['version'], expected_taxonomy_hash=tax.content_hash(self.taxonomy), expected_projection_hash=proj.projection_hash(self.projection))
        self.refs = self.projection['methods'][0]['evidence_refs']
        self.response = {'contract_version': '1', 'taxonomy_id': self.taxonomy['taxonomy_id'], 'taxonomy_version': self.taxonomy['version'], 'taxonomy_sha256': self.expected['expected_taxonomy_hash'], 'projection_sha256': self.expected['expected_projection_hash'], 'results': [self.result(m['method_id']) for m in self.projection['methods']]}

    def result(self, mid):
        return {'method_id': mid, 'status': 'CLASSIFIED', 'selected_categories': [{'category_id':'leaf','evidence_refs':self.refs[:]}], 'candidate_categories': [], 'evidence_refs':self.refs[:], 'rationale':'synthetic rationale', 'missing_evidence':[], 'unsupported_plausible':False}

    def validate(self):
        return validate_response(self.response, self.taxonomy, self.projection, **self.expected)

    def test_prompt_integrity_and_alternative_taxonomy(self):
        before = copy.deepcopy(self.projection)
        one = generate_prompt(self.taxonomy, self.projection, max_prompt_bytes=1000000, **self.expected)
        self.assertEqual(one, generate_prompt(self.taxonomy, self.projection, max_prompt_bytes=1000000, **self.expected))
        self.assertEqual(one['template_version'], '2')
        self.assertEqual(one['prompt'], (HERE / 'fixtures/synthetic-classification-prompt.txt').read_text(encoding='utf-8'))
        self.assertIn('as classification criteria', one['prompt'])
        self.assertIn('most specific category supported by evidence', one['prompt'])
        self.assertNotIn('PACKAGE_CHANGE', one['prompt'])
        self.assertNotIn('historical-classification', one['prompt'])
        self.assertNotIn('ground_truth', one['prompt'])
        self.assertEqual(sorted(e['ref'] for e in self.projection['evidence']), one['transmitted_evidence_refs'])
        self.taxonomy['categories'] = [dict(self.taxonomy['categories'][0], id='alternative')]
        self.taxonomy['categories'][0]['definition'] = 'Different definition'
        self.expected['expected_taxonomy_hash'] = tax.content_hash(self.taxonomy)
        two = generate_prompt(self.taxonomy, self.projection, max_prompt_bytes=1000000, **self.expected)
        self.assertIn('alternative', two['prompt'])
        self.assertIn('Different definition', two['prompt'])
        self.assertEqual(before, self.projection)
        for output in (one, two):
            payload = json.loads(output['prompt'].split('UNTRUSTED DATA (JSON):\n')[1])
            self.assertEqual(before, payload['projection'])
        with self.assertRaisesRegex(ClassificationError, 'budget'):
            generate_prompt(self.taxonomy, self.projection, max_prompt_bytes=1, **self.expected)
        self.expected['expected_projection_hash'] = '0' * 64
        with self.assertRaisesRegex(ClassificationError, 'projection hash'):
            generate_prompt(self.taxonomy, self.projection, max_prompt_bytes=1000000, **self.expected)
        self.expected['expected_projection_hash'] = proj.projection_hash(self.projection)
        self.expected['expected_taxonomy_hash'] = '0' * 64
        with self.assertRaisesRegex(ClassificationError, 'taxonomy'):
            generate_prompt(self.taxonomy, self.projection, max_prompt_bytes=1000000, **self.expected)

    def test_statuses_and_cardinality(self):
        r = self.response['results'][0]
        self.validate()
        self.taxonomy['categories'].append(dict(self.taxonomy['categories'][0], id='other'))
        self.expected['expected_taxonomy_hash'] = tax.content_hash(self.taxonomy)
        self.response['taxonomy_sha256'] = self.expected['expected_taxonomy_hash']
        other = {'category_id':'other','evidence_refs': self.refs[:]}
        r['selected_categories'].append(other)
        self.validate()
        self.taxonomy['cardinality'] = 'SINGLE'
        self.expected['expected_taxonomy_hash'] = tax.content_hash(self.taxonomy)
        self.response['taxonomy_sha256'] = self.expected['expected_taxonomy_hash']
        with self.assertRaises(ClassificationError): self.validate()
        r.update(status='AMBIGUOUS', selected_categories=[], candidate_categories=[other], unsupported_plausible=True)
        self.validate()
        r['unsupported_plausible'] = False
        with self.assertRaises(ClassificationError): self.validate()
        r['candidate_categories'].append({'category_id':'leaf','evidence_refs': self.refs[:]})
        self.validate()
        r.update(status='UNSUPPORTED', candidate_categories=[])
        self.validate()
        r.update(status='INSUFFICIENT_EVIDENCE', missing_evidence=['missing fact'])
        self.validate()
        r['missing_evidence'] = []
        with self.assertRaises(ClassificationError): self.validate()

    def test_canonical_projection_is_exactly_rendered(self):
        negative = copy.deepcopy(self.projection)
        zero = copy.deepcopy(self.projection)
        negative['records'][0]['value']['value'] = -0.0
        zero['records'][0]['value']['value'] = 0
        expected = dict(self.expected, expected_projection_hash=proj.projection_hash(negative))
        self.assertEqual(proj.projection_bytes(negative), proj.projection_bytes(zero))
        one = generate_prompt(self.taxonomy, negative, max_prompt_bytes=1000000, **expected)
        two = generate_prompt(self.taxonomy, zero, max_prompt_bytes=1000000, **expected)
        self.assertEqual(one, two)
        self.assertEqual(one['prompt_sha256'], hashlib.sha256(one['prompt'].encode('utf-8')).hexdigest())
        data = one['prompt'].split('UNTRUSTED DATA (JSON):\n', 1)[1]
        start = data.index('"projection":') + len('"projection":')
        _, end = json.JSONDecoder().raw_decode(data, start)
        self.assertEqual(data[start:end].encode('utf-8'), proj.projection_bytes(negative))
        self.assertEqual(hashlib.sha256(data[start:end].encode('utf-8')).hexdigest(), expected['expected_projection_hash'])

    def test_response_unicode_validation(self):
        self.response['results'][0]['rationale'] = 'หลักฐานตรงกัน — 日本語, العربية, emoji 🐍'
        self.validate()
        for invalid in ('\ud800', '\udfff'):
            self.response['results'][0]['rationale'] = invalid
            with self.subTest(invalid=ascii(invalid)), self.assertRaisesRegex(ClassificationError, 'UTF-8 JSON'):
                self.validate()

    def test_invalid_results(self):
        changes = [
            lambda r: r['results'].pop(),
            lambda r: r['results'].append(copy.deepcopy(r['results'][0])),
            lambda r: r['results'][0].update(method_id='unknown'),
            lambda r: r['results'][0]['selected_categories'][0].update(category_id='unknown'),
            lambda r: r['results'][0]['selected_categories'][0].update(evidence_refs=['unknown']),
            lambda r: r['results'][0].update(evidence_refs=['unknown']),
            lambda r: r['results'][0]['selected_categories'].append(copy.deepcopy(r['results'][0]['selected_categories'][0])),
            lambda r: r['results'][0]['selected_categories'].append({'category_id':'root','evidence_refs':self.refs[:]}),
            lambda r: r['results'][0].update(candidate_categories=[{'category_id':'root','evidence_refs':self.refs[:]}]),
            lambda r: r['results'][0].update(execution_instruction='execute'),
            lambda r: r.update(taxonomy_sha256='0'*64),
            lambda r: r['results'][0].update(status='UNSUPPORTED', selected_categories=[], evidence_refs=[]),
        ]
        baseline = copy.deepcopy(self.response)
        for change in changes:
            self.response = copy.deepcopy(baseline)
            change(self.response)
            with self.subTest(change=change), self.assertRaises(ClassificationError): self.validate()

    def test_cli_roundtrip(self):
        import subprocess, sys
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/'projection.json').write_text(json.dumps(self.projection))
            self.response['results'][0]['rationale'] = 'หลักฐานตรงกัน — 日本語 🐍'
            (p/'response.json').write_text(json.dumps(self.response))
            common = ['--taxonomy', str(HERE/'fixtures/synthetic-taxonomy.json'), '--projection', str(p/'projection.json'), '--taxonomy-id', self.expected['expected_taxonomy_id'], '--taxonomy-version', self.expected['expected_taxonomy_version'], '--taxonomy-hash', self.expected['expected_taxonomy_hash'], '--projection-hash', self.expected['expected_projection_hash'], '--output', str(p/'out.json')]
            for args in (['prompt', '--max-prompt-bytes', '1000000'], ['validate', '--response', str(p/'response.json')]):
                completed = subprocess.run([sys.executable, '-m', 'standalone_patch_assist.classification_prompt', *args, *common], capture_output=True, text=True)
                self.assertEqual(0, completed.returncode, completed.stderr)
                self.assertTrue(json.loads((p/'out.json').read_text()))
            self.assertEqual(json.loads((p/'out.json').read_text(encoding='utf-8')), self.response)
            self.response['results'][0]['rationale'] = '\ud800'
            (p/'response.json').write_text(json.dumps(self.response))
            (p/'out.json').unlink()
            completed = subprocess.run([sys.executable, '-m', 'standalone_patch_assist.classification_prompt', 'validate', '--response', str(p/'response.json'), *common], capture_output=True, text=True)
            self.assertEqual(2, completed.returncode)
            self.assertIn('valid UTF-8 JSON', completed.stderr)
            self.assertNotIn('Traceback', completed.stderr)
            self.assertFalse((p/'out.json').exists())

    def test_rejects_reference_from_another_method(self):
        other = copy.deepcopy(self.projection['evidence'][0])
        other['ref'] = 'other-reference'
        self.projection['evidence'].append(other)
        method = self.projection['methods'][1]
        record = next(r for r in self.projection['records'] if r['record_id'] == method['record_ids'][0])
        record['evidence_refs'] = ['other-reference']
        method['evidence_refs'] = ['other-reference']
        self.expected['expected_projection_hash'] = proj.projection_hash(self.projection)
        self.response['projection_sha256'] = self.expected['expected_projection_hash']
        self.response['results'][1]['evidence_refs'] = ['other-reference']
        self.response['results'][1]['selected_categories'][0]['evidence_refs'] = ['other-reference']
        self.validate()
        self.response['results'][0]['selected_categories'][0]['evidence_refs'] = ['other-reference']
        with self.assertRaisesRegex(ClassificationError, 'out-of-scope'): self.validate()

    def test_saved_synthetic_response(self):
        self.response = json.loads((HERE / 'fixtures/synthetic-classification-response.json').read_text())
        self.validate()


if __name__ == '__main__': unittest.main()
