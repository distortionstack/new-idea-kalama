import unittest
from research.viper_e01.e02_contract import add_review, checklist_hash, contract_hash, load_checklist, new_assessments


class E02Tests(unittest.TestCase):
    def test_checklist_and_hashes(self):
        checks=load_checklist()['checks']
        self.assertEqual(len(checks),12)
        self.assertEqual(len(checklist_hash()),64)
        self.assertEqual(len(contract_hash()),64)
        self.assertTrue(all(all(c[k] for k in ('pass','fail','not_applicable','responsible','evidence','dimension')) for c in checks))
        self.assertEqual(len({c['pass'] for c in checks}), 12)
        self.assertEqual(len({c['fail'] for c in checks}), 12)
        self.assertEqual(len({c['evidence'] for c in checks}), 12)

    def test_independent_reviews_after_parse_failure(self):
        a=new_assessments()
        a=add_review(a,'target_correctness','r1','PASS','Supported by evidence',['raw_response.txt'],'2026-12-18T00:00:00Z')
        a=add_review(a,'target_correctness','r2','FAIL','Contradicted by evidence',['raw_response.txt'],'2026-12-18T00:00:00Z')
        self.assertEqual([r['decision'] for r in a['target_correctness']],['PASS','FAIL'])
        with self.assertRaises(ValueError):
            add_review(a,'target_correctness','r1','PASS','duplicate',['raw_response.txt'],'2026-12-18T00:00:00Z')

    def test_missing_required_script_cannot_be_na_or_pass(self):
        for decision in ('PASS','NOT_APPLICABLE'):
            with self.assertRaises(ValueError):
                add_review(new_assessments(),'syntax_correctness','r1',decision,'No script',['raw_response.txt'],'2026-12-18T00:00:00Z',response_status='PATCH_GENERATION',script_present=False)
        a=add_review(new_assessments(),'syntax_correctness','r1','FAIL','Required script absent',['raw_response.txt'],'2026-12-18T00:00:00Z',response_status='PATCH_GENERATION',script_present=False)
        self.assertEqual(a['syntax_correctness'][0]['decision'],'FAIL')

    def test_response_contract_cannot_be_not_applicable(self):
        with self.assertRaises(ValueError):
            add_review(new_assessments(),'response_contract','r1','NOT_APPLICABLE','No reason to skip',[],'2026-12-18T00:00:00Z')
